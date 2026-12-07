// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Egress policy of the Agent Shield proxy: which (host, port) an agent may reach, which resolved
//! addresses are never dialed, and the one-shot resolve + pinned connect (no DNS rebinding).
//!
//! The rule that matters most: nothing is ever forwarded to loopback or to an address of this
//! host, because the console on 127.0.0.1:8000 trusts its callers without a login. Private,
//! CGNAT and unique-local addresses are reachable only through an egress entry with
//! `internal = 1`; link-local (cloud metadata), multicast, documentation, reserved and
//! IPv4-mapped addresses never are.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub const MAX_HOST_LEN: usize = 253;
/// More resolved addresses than this are cut (each one is still checked before the cut).
const MAX_ADDRESSES: usize = 32;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// This host's interface addresses are read again after this time.
const HOST_ADDRESSES_TTL: Duration = Duration::from_secs(30);

/// A validated target host: a lowercase DNS name without the trailing dot, or an IP literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

impl Host {
    /// Parses a host as it appears in a CONNECT authority, a URL or an egress entry
    /// (`[v6]` brackets accepted). `None` for anything that is not a plain name or address.
    pub fn parse(raw: &str) -> Option<Host> {
        let raw = raw.trim();
        if let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return inner.parse::<Ipv6Addr>().ok().map(|ip| Host::Ip(IpAddr::V6(ip)));
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Some(Host::Ip(ip));
        }
        let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        valid_dns_name(&name).then_some(Host::Name(name))
    }

    /// The form used in egress entries, audit rows and the per-host counters.
    pub fn key(&self) -> String {
        match self {
            Host::Name(name) => name.clone(),
            Host::Ip(ip) => ip.to_string(),
        }
    }

    /// The host as written in a URL authority (`[v6]` in brackets).
    pub fn url_host(&self) -> String {
        match self {
            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
            other => other.key(),
        }
    }

    /// `localhost` and its subdomains: always this machine, whatever DNS says.
    pub fn is_localhost_name(&self) -> bool {
        matches!(self, Host::Name(n) if n == "localhost" || n.ends_with(".localhost"))
    }
}

/// A DNS name: labels of letters, digits, `-` and `_`, the last one starting with a letter
/// (so numeric forms like `127.1`, `2130706433` or `0x7f.1`, which the system resolver reads
/// as addresses, are never names).
pub fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return false;
    }
    let labels_ok = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    labels_ok && name.rsplit('.').next().is_some_and(|last| last.as_bytes()[0].is_ascii_alphabetic())
}

/// One row of `shield_egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEntry {
    pub host: String,
    pub port: u16,
    pub internal: bool,
}

/// Whether an entry's host (a name, an IP, or `*.suffix` for the subdomains of `suffix`)
/// covers `host`. A wildcard never covers the bare suffix itself nor an IP literal.
pub fn host_matches(pattern: &str, host: &Host) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return match host {
            Host::Name(name) => name.len() > suffix.len() + 1 && name.ends_with(suffix) && name.as_bytes()[name.len() - suffix.len() - 1] == b'.',
            Host::Ip(_) => false,
        };
    }
    match (Host::parse(pattern), host) {
        (Some(Host::Ip(a)), Host::Ip(b)) => a.to_canonical() == b.to_canonical() && a.is_ipv4() == b.is_ipv4(),
        (Some(Host::Name(a)), Host::Name(b)) => &a == b,
        _ => false,
    }
}

/// `Some(internal)` when an entry covers (host, port): `internal` is true when any covering
/// entry allows private addresses.
pub fn allowance(entries: &[EgressEntry], host: &Host, port: u16) -> Option<bool> {
    let covering: Vec<&EgressEntry> = entries.iter().filter(|e| e.port == port && host_matches(&e.host, host)).collect();
    (!covering.is_empty()).then(|| covering.iter().any(|e| e.internal))
}

// ---------- address classes ----------

fn v4_class(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    if o[0] == 0 {
        // 0.0.0.0/8: Linux delivers 0.0.0.0 to this machine
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_link_local() {
        return Some("link_local");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if ip.is_broadcast() {
        return Some("broadcast");
    }
    if ip.is_documentation() {
        return Some("documentation");
    }
    if ip.is_private() {
        return Some("private");
    }
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return Some("cgnat");
    }
    // 192.0.0.0/24 protocol assignments, 192.88.99.0/24 6to4 relay, 198.18.0.0/15 benchmarking, 240.0.0.0/4
    if (o[0], o[1], o[2]) == (192, 0, 0) || (o[0], o[1], o[2]) == (192, 88, 99) || (o[0] == 198 && (o[1] & 0xfe) == 18) || o[0] >= 240 {
        return Some("reserved");
    }
    None
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

fn v6_class(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (the old compatible form)
    if ip.to_ipv4_mapped().is_some() || s[..6].iter().all(|&x| x == 0) {
        return Some("mapped");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return Some("link_local");
    }
    if (s[0] & 0xff00) == 0xff00 {
        return Some("multicast");
    }
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0 {
        return Some("private");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return Some("documentation");
    }
    // NAT64 well-known prefix: judged by the IPv4 address it carries
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return v4_class(embedded_v4(s[6], s[7]));
    }
    // 6to4: judged by the IPv4 address it carries
    if s[0] == 0x2002 {
        return v4_class(embedded_v4(s[1], s[2]));
    }
    // NAT64 local use, Teredo, discard-only, ORCHID and other IETF blocks
    if (s[0], s[1]) == (0x64, 0xff9b) || (s[0], s[1]) == (0x2001, 0) || s[..4] == [0x100, 0, 0, 0] || (s[0] == 0x2001 && s[1] < 0x200) {
        return Some("reserved");
    }
    None
}

/// The class of a non-public address (`None` for a public one).
pub fn address_class(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_class(v4),
        IpAddr::V6(v6) => v6_class(v6),
    }
}

/// Why `ip` must not be dialed, or `None` when it may. `internal` (an egress entry with
/// `internal = 1`) opens private, CGNAT and unique-local addresses, never loopback or this host.
pub fn refusal(ip: IpAddr, internal: bool, this_host: &[IpAddr]) -> Option<&'static str> {
    let class = address_class(ip);
    if matches!(class, Some("loopback" | "unspecified")) {
        return class;
    }
    let canonical = ip.to_canonical();
    if this_host.iter().any(|own| own.to_canonical() == canonical) {
        return Some("this_host");
    }
    match class {
        Some("private" | "cgnat") if internal => None,
        other => other,
    }
}

/// The first refusal among the resolved addresses: one bad address refuses them all.
pub fn check_addresses(addrs: &[IpAddr], internal: bool) -> Result<(), &'static str> {
    if addrs.is_empty() {
        return Err("resolve_failed");
    }
    let own = host_addresses();
    match addrs.iter().find_map(|ip| refusal(*ip, internal, &own)) {
        Some(class) => Err(class),
        None => Ok(()),
    }
}

// ---------- this host's addresses ----------

static HOST_ADDRESSES: LazyLock<Mutex<(Option<Instant>, Vec<IpAddr>)>> = LazyLock::new(|| Mutex::new((None, Vec::new())));

/// Every address of this host's interfaces (cached for a few seconds).
pub fn host_addresses() -> Vec<IpAddr> {
    let mut cache = HOST_ADDRESSES.lock().unwrap_or_else(|p| p.into_inner());
    if cache.0.is_none_or(|at| at.elapsed() > HOST_ADDRESSES_TTL) {
        *cache = (Some(Instant::now()), read_interface_addresses());
    }
    cache.1.clone()
}

#[cfg(unix)]
fn read_interface_addresses() -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a list that freeifaddrs releases below; every pointer is
    // checked for null and each sockaddr is read as the type its family names.
    unsafe {
        if libc::getifaddrs(&mut addrs) != 0 {
            return found;
        }
        let mut cursor = addrs;
        while !cursor.is_null() {
            let entry = &*cursor;
            cursor = entry.ifa_next;
            if entry.ifa_addr.is_null() {
                continue;
            }
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    found.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                }
                libc::AF_INET6 => {
                    let sin6 = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    found.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(addrs);
    }
    found.sort();
    found.dedup();
    found
}

#[cfg(not(unix))]
fn read_interface_addresses() -> Vec<IpAddr> {
    // the sandbox runs on Linux only; elsewhere the proxy never has a client
    Vec::new()
}

// ---------- resolve once, dial the pinned address ----------

/// Test-only redirections. They take effect only while `OMNIA_TESTING=1` (the test runs): a
/// name resolves to the given addresses, and a dial to one (address, port) goes to another
/// socket. The address policy still runs on the resolved addresses, so a test target on
/// loopback is reachable only behind a private address and an `internal` entry; production
/// code never installs hooks.
#[derive(Debug, Clone, Default)]
pub struct TestHooks {
    pub resolve: HashMap<String, Vec<IpAddr>>,
    pub redirect: HashMap<SocketAddr, SocketAddr>,
}

static HOOKS: RwLock<Option<TestHooks>> = RwLock::new(None);

#[doc(hidden)]
pub fn set_test_hooks(hooks: Option<TestHooks>) {
    *HOOKS.write().unwrap_or_else(|p| p.into_inner()) = hooks;
}

fn hooks() -> Option<TestHooks> {
    if !crate::threats::is_test_env() {
        return None;
    }
    HOOKS.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Where a dial to `target` really goes (only a test hook changes it).
pub fn dial_address(target: SocketAddr) -> SocketAddr {
    hooks().and_then(|h| h.redirect.get(&target).copied()).unwrap_or(target)
}

/// Resolves `host` once. Literal addresses are returned as they are.
pub async fn resolve(host: &Host, port: u16) -> Result<Vec<IpAddr>, &'static str> {
    let name = match host {
        Host::Ip(ip) => return Ok(vec![*ip]),
        Host::Name(name) => name,
    };
    if let Some(ips) = hooks().and_then(|h| h.resolve.get(name).cloned()) {
        return Ok(ips);
    }
    let found = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((name.as_str(), port)))
        .await
        .map_err(|_| "resolve_failed")?
        .map_err(|_| "resolve_failed")?;
    let mut ips: Vec<IpAddr> = Vec::new();
    for addr in found {
        if !ips.contains(&addr.ip()) {
            ips.push(addr.ip());
        }
        if ips.len() >= MAX_ADDRESSES {
            break;
        }
    }
    if ips.is_empty() {
        return Err("resolve_failed");
    }
    Ok(ips)
}

/// Connects to the first reachable checked address; never resolves again.
pub async fn dial(addrs: &[IpAddr], port: u16) -> Result<TcpStream, &'static str> {
    for ip in addrs {
        let target = dial_address(SocketAddr::new(*ip, port));
        if let Ok(Ok(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err("connect_failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_parse_and_numeric_names_are_refused() {
        assert_eq!(Host::parse("API.Example.com."), Some(Host::Name("api.example.com".into())));
        assert_eq!(Host::parse("[::1]"), Some(Host::Ip(ip("::1"))));
        assert_eq!(Host::parse("10.0.0.1"), Some(Host::Ip(ip("10.0.0.1"))));
        for bad in ["127.1", "2130706433", "0x7f.1", "a..b", "-a.com", "a b.com", "", "exa$mple.com", "*.example.com"] {
            assert_eq!(Host::parse(bad), None, "{bad}");
        }
        assert!(Host::parse("localhost").unwrap().is_localhost_name());
        assert!(Host::parse("foo.localhost").unwrap().is_localhost_name());
    }

    #[test]
    fn wildcards_cover_subdomains_only() {
        let sub = Host::parse("api.example.com").unwrap();
        assert!(host_matches("*.example.com", &sub));
        assert!(!host_matches("*.example.com", &Host::parse("example.com").unwrap()));
        assert!(!host_matches("*.example.com", &Host::parse("badexample.com").unwrap()));
        assert!(host_matches("api.example.com", &sub));
        assert!(!host_matches("*.example.com", &Host::parse("10.0.0.1").unwrap()));
        let entries = vec![
            EgressEntry { host: "api.example.com".into(), port: 443, internal: false },
            EgressEntry { host: "*.example.com".into(), port: 443, internal: true },
        ];
        assert_eq!(allowance(&entries, &sub, 443), Some(true));
        assert_eq!(allowance(&entries, &sub, 80), None);
        assert_eq!(allowance(&entries, &Host::parse("other.org").unwrap(), 443), None);
    }

    #[test]
    fn address_classes() {
        for (addr, class) in [
            ("127.0.0.1", Some("loopback")),
            ("127.8.9.1", Some("loopback")),
            ("0.0.0.0", Some("unspecified")),
            ("0.1.2.3", Some("unspecified")),
            ("169.254.169.254", Some("link_local")),
            ("224.0.0.1", Some("multicast")),
            ("255.255.255.255", Some("broadcast")),
            ("10.1.2.3", Some("private")),
            ("172.16.0.1", Some("private")),
            ("192.168.1.1", Some("private")),
            ("100.64.0.1", Some("cgnat")),
            ("100.127.255.254", Some("cgnat")),
            ("192.0.2.1", Some("documentation")),
            ("198.18.0.1", Some("reserved")),
            ("240.0.0.1", Some("reserved")),
            ("8.8.8.8", None),
            ("100.128.0.1", None),
            ("::1", Some("loopback")),
            ("::", Some("unspecified")),
            ("::ffff:8.8.8.8", Some("mapped")),
            ("::ffff:127.0.0.1", Some("mapped")),
            ("::127.0.0.1", Some("mapped")),
            ("fe80::1", Some("link_local")),
            ("ff02::1", Some("multicast")),
            ("fd00::1", Some("private")),
            ("2001:db8::1", Some("documentation")),
            ("64:ff9b::7f00:1", Some("loopback")),
            ("64:ff9b::808:808", None),
            ("2002:7f00:1::", Some("loopback")),
            ("2001::1", Some("reserved")),
            ("2606:4700::1111", None),
        ] {
            assert_eq!(address_class(ip(addr)), class, "{addr}");
        }
    }

    #[test]
    fn internal_opens_private_but_never_loopback_or_this_host() {
        let own = vec![ip("192.168.50.7"), ip("127.0.0.1")];
        assert_eq!(refusal(ip("10.0.0.1"), false, &own), Some("private"));
        assert_eq!(refusal(ip("10.0.0.1"), true, &own), None);
        assert_eq!(refusal(ip("100.64.1.1"), true, &own), None);
        assert_eq!(refusal(ip("fd12::1"), true, &own), None);
        assert_eq!(refusal(ip("127.0.0.1"), true, &own), Some("loopback"));
        assert_eq!(refusal(ip("192.168.50.7"), true, &own), Some("this_host"));
        assert_eq!(refusal(ip("169.254.169.254"), true, &own), Some("link_local"));
        assert_eq!(refusal(ip("::ffff:10.0.0.1"), true, &own), Some("mapped"));
        assert_eq!(refusal(ip("8.8.8.8"), false, &own), None);
    }

    #[test]
    fn one_bad_address_refuses_the_whole_answer() {
        assert_eq!(check_addresses(&[ip("8.8.8.8"), ip("127.0.0.1")], true), Err("loopback"));
        assert_eq!(check_addresses(&[], false), Err("resolve_failed"));
        assert_eq!(check_addresses(&[ip("8.8.8.8")], false), Ok(()));
    }

    #[test]
    fn this_hosts_addresses_include_loopback() {
        // every Unix host has a loopback interface
        #[cfg(unix)]
        assert!(host_addresses().iter().any(|a| a.is_loopback()));
    }
}
