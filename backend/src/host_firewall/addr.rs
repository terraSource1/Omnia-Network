// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one parser of a block target (threat model T-004): every block path hands its raw text
//! here and gets a typed unicast `IpAddr` back, IPv4 or IPv6, or a refusal. Only the parsed value
//! ever reaches an argument list or a proposal, never the raw text.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Why an address cannot be blocked (fixed ids, logged and returned by the API).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrRefusal {
    NotAnAddress,
    Unspecified,
    Loopback,
    Broadcast,
    Multicast,
    LinkLocal,
    OwnAddress,
    /// This host's default gateway: blocking it cuts the server off.
    Gateway,
    /// A DNS server this host uses (`/etc/resolv.conf`).
    DnsServer,
    /// The address an Admin changed the firewall settings from.
    AdminClient,
}

impl AddrRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAnAddress => "not_an_address",
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::Broadcast => "broadcast",
            Self::Multicast => "multicast",
            Self::LinkLocal => "link_local",
            Self::OwnAddress => "own_address",
            Self::Gateway => "gateway",
            Self::DnsServer => "dns_server",
            Self::AdminClient => "admin_client",
        }
    }
}

/// Parses `raw` (one plain address: no network, range, port or host name) and refuses what must
/// never be blocked: unspecified, loopback, broadcast, multicast and link-local addresses, and
/// `own` (this server's addresses). An IPv4-mapped IPv6 address becomes its IPv4 address.
pub fn parse_target(raw: &str, own: &[IpAddr]) -> Result<IpAddr, AddrRefusal> {
    let ip = raw.trim().parse::<IpAddr>().map_err(|_| AddrRefusal::NotAnAddress)?.to_canonical();
    if ip.is_unspecified() {
        return Err(AddrRefusal::Unspecified);
    }
    if ip.is_loopback() {
        return Err(AddrRefusal::Loopback);
    }
    if ip.is_multicast() {
        return Err(AddrRefusal::Multicast);
    }
    match ip {
        IpAddr::V4(v4) if v4.is_broadcast() => return Err(AddrRefusal::Broadcast),
        IpAddr::V4(v4) if v4.is_link_local() => return Err(AddrRefusal::LinkLocal),
        // fe80::/10
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => return Err(AddrRefusal::LinkLocal),
        _ => {}
    }
    if own.contains(&ip) {
        return Err(AddrRefusal::OwnAddress);
    }
    Ok(ip)
}

/// `parse_target` against this server's own addresses.
pub fn parse_here(raw: &str) -> Result<IpAddr, AddrRefusal> {
    parse_target(raw, &own_addresses())
}

const OWN_TTL: Duration = Duration::from_secs(300);
static OWN: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);

/// This server's addresses: its interfaces and the configured listen address (cached 5 minutes).
pub fn own_addresses() -> Vec<IpAddr> {
    let mut cache = OWN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, list)) = cache.as_ref() {
        if at.elapsed() < OWN_TTL {
            return list.clone();
        }
    }
    let mut list: Vec<IpAddr> = sysinfo::Networks::new_with_refreshed_list()
        .map(|networks| networks.values().flat_map(|data| data.ip_networks().iter().map(|n| n.addr.to_canonical())).collect())
        .unwrap_or_default();
    list.extend(crate::config::listen_addr().ok().map(|a| a.ip().to_canonical()).filter(|ip| !ip.is_unspecified()));
    list.sort();
    list.dedup();
    *cache = Some((Instant::now(), list.clone()));
    list
}

/// Addresses that keep this server reachable and usable, never blocked: the default gateway, the
/// DNS servers and the addresses Admins changed the firewall settings from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protected {
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub admins: Vec<IpAddr>,
}

impl Protected {
    /// This host's gateway and DNS servers (cached 5 minutes) and the remembered Admin addresses.
    pub fn system() -> Self {
        let (gateways, dns) = infrastructure();
        Self { gateways, dns, admins: admin_addresses() }
    }

    /// Why `ip` must not be blocked, if it must not.
    pub fn refusal(&self, ip: IpAddr) -> Option<AddrRefusal> {
        if self.gateways.contains(&ip) {
            Some(AddrRefusal::Gateway)
        } else if self.dns.contains(&ip) {
            Some(AddrRefusal::DnsServer)
        } else if self.admins.contains(&ip) {
            Some(AddrRefusal::AdminClient)
        } else {
            None
        }
    }
}

const RESOLV_CONF: &str = "/etc/resolv.conf";
static INFRA: Mutex<Option<(Instant, Vec<IpAddr>, Vec<IpAddr>)>> = Mutex::new(None);

fn infrastructure() -> (Vec<IpAddr>, Vec<IpAddr>) {
    let mut cache = INFRA.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, gateways, dns)) = cache.as_ref() {
        if at.elapsed() < OWN_TTL {
            return (gateways.clone(), dns.clone());
        }
    }
    let gateways: Vec<IpAddr> = crate::platform::default_gateway().map(|(gw, _)| IpAddr::V4(gw)).into_iter().collect();
    let dns = std::fs::read_to_string(RESOLV_CONF).map(|text| nameservers(&text)).unwrap_or_default();
    *cache = Some((Instant::now(), gateways.clone(), dns.clone()));
    (gateways, dns)
}

/// The `nameserver` lines of a resolv.conf (a zone suffix such as `%eth0` is dropped).
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next()).flatten()
        })
        .filter_map(|addr| addr.split('%').next()?.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
        .collect()
}

/// Admin addresses are remembered this long after their last firewall change.
const ADMIN_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_ADMINS: usize = 64;
static ADMINS: Mutex<Vec<(IpAddr, Instant)>> = Mutex::new(Vec::new());

/// Remembers the address an Admin changed the firewall settings from (never blocked for 24 h).
pub fn remember_admin(raw: &str) {
    let Ok(ip) = raw.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) else { return };
    let mut admins = ADMINS.lock().unwrap_or_else(|e| e.into_inner());
    admins.retain(|(known, at)| *known != ip && at.elapsed() < ADMIN_TTL);
    if admins.len() >= MAX_ADMINS {
        admins.remove(0);
    }
    admins.push((ip, Instant::now()));
}

fn admin_addresses() -> Vec<IpAddr> {
    ADMINS.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, at)| at.elapsed() < ADMIN_TTL).map(|(ip, _)| *ip).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicast_v4_and_v6_are_accepted_and_normalised() {
        assert_eq!(parse_target(" 203.0.113.9 ", &[]), Ok("203.0.113.9".parse().unwrap()));
        assert_eq!(parse_target("2001:db8::7", &[]), Ok("2001:db8::7".parse().unwrap()));
        assert_eq!(parse_target("::ffff:203.0.113.9", &[]), Ok("203.0.113.9".parse().unwrap()), "mapped becomes IPv4");
        assert_eq!(parse_target("10.55.0.4", &[]), Ok("10.55.0.4".parse().unwrap()));
    }

    #[test]
    fn everything_that_must_never_be_blocked_is_refused() {
        let cases = [
            ("", AddrRefusal::NotAnAddress),
            ("203.0.113.9/32", AddrRefusal::NotAnAddress),
            ("0.0.0.0/0", AddrRefusal::NotAnAddress),
            ("203.0.113.1-203.0.113.9", AddrRefusal::NotAnAddress),
            ("example.com", AddrRefusal::NotAnAddress),
            ("203.0.113.9;reboot", AddrRefusal::NotAnAddress),
            ("-j ACCEPT", AddrRefusal::NotAnAddress),
            ("203.0.113.9:80", AddrRefusal::NotAnAddress),
            ("0.0.0.0", AddrRefusal::Unspecified),
            ("::", AddrRefusal::Unspecified),
            ("127.0.0.1", AddrRefusal::Loopback),
            ("127.8.0.1", AddrRefusal::Loopback),
            ("::1", AddrRefusal::Loopback),
            ("::ffff:127.0.0.1", AddrRefusal::Loopback),
            ("255.255.255.255", AddrRefusal::Broadcast),
            ("224.0.0.1", AddrRefusal::Multicast),
            ("239.255.255.250", AddrRefusal::Multicast),
            ("ff02::1", AddrRefusal::Multicast),
            ("169.254.10.1", AddrRefusal::LinkLocal),
            ("fe80::1", AddrRefusal::LinkLocal),
            ("febf::1", AddrRefusal::LinkLocal),
        ];
        for (raw, refusal) in cases {
            assert_eq!(parse_target(raw, &[]), Err(refusal), "{raw}");
        }
    }

    #[test]
    fn the_gateway_the_dns_servers_and_admin_addresses_are_protected() {
        let resolv = "# generated\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch example.org\nnameserver   2001:db8::53\n";
        let dns = nameservers(resolv);
        assert_eq!(dns, ["192.0.2.53".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap(), "2001:db8::53".parse().unwrap()]);
        let protected = Protected { gateways: vec!["192.0.2.1".parse().unwrap()], dns, admins: vec!["198.51.100.7".parse().unwrap()] };
        assert_eq!(protected.refusal("192.0.2.1".parse().unwrap()), Some(AddrRefusal::Gateway));
        assert_eq!(protected.refusal("2001:db8::53".parse().unwrap()), Some(AddrRefusal::DnsServer));
        assert_eq!(protected.refusal("198.51.100.7".parse().unwrap()), Some(AddrRefusal::AdminClient));
        assert_eq!(protected.refusal("198.51.100.8".parse().unwrap()), None);
        remember_admin("::ffff:198.51.100.77");
        assert!(admin_addresses().contains(&"198.51.100.77".parse().unwrap()));
    }

    #[test]
    fn the_servers_own_address_is_refused() {
        let own: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "2001:db8::10".parse().unwrap()];
        assert_eq!(parse_target("192.0.2.10", &own), Err(AddrRefusal::OwnAddress));
        assert_eq!(parse_target("::ffff:192.0.2.10", &own), Err(AddrRefusal::OwnAddress));
        assert_eq!(parse_target("2001:db8::10", &own), Err(AddrRefusal::OwnAddress));
        assert!(parse_target("192.0.2.11", &own).is_ok());
    }
}
