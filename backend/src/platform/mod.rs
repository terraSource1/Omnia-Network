// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Network facts of this host, one implementation per operating system (session 13 contract).
//!
//! Every caller asks this module, never the OS directly, for: the host name, the ARP (IPv4
//! neighbour) table, the default gateway, the MACs of the local interfaces and one ICMP echo.
//! Linux keeps the code Omnia always used (`/proc/net/arp`, `ip`, the `ping` program); Windows
//! uses the IP Helper API (no admin rights, no driver); macOS parses `arp`, `route`, `ifconfig`
//! and `ping`. A fact that cannot be read is empty / `None`, never an error or a guess.
//!
//! External programs run with argument lists (never a shell), and only with values Omnia
//! produced itself (an `Ipv4Addr` printed back to text).

use std::net::Ipv4Addr;
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as imp;

// The macOS parsers are pure functions, compiled for the tests on every system.
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
compile_error!("Omnia's network facts exist for Linux, Windows and macOS only (src/platform/)");

/// One IPv4 neighbour with a resolved link-layer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    /// `aa:bb:cc:dd:ee:ff`, lower case, never all-zero.
    pub mac: String,
    /// The interface the neighbour was seen on (may be empty when the OS does not say).
    pub iface: String,
}

/// `"linux"`, `"windows"` or `"macos"`.
pub const OS: &str = imp::OS;

/// The host name used when the system gives none.
pub const FALLBACK_HOSTNAME: &str = "omnia";

/// This machine's name; never empty (falls back to `"omnia"`).
pub fn hostname() -> String {
    let name = imp::hostname();
    let name = name.trim();
    if name.is_empty() {
        FALLBACK_HOSTNAME.to_string()
    } else {
        name.to_string()
    }
}

/// The complete IPv4 neighbour entries the kernel holds now (nothing is sent on the network).
/// Empty when the table cannot be read. Blocking: call it from `spawn_blocking`.
pub fn arp_table() -> Vec<ArpEntry> {
    imp::arp_table()
}

/// The IPv4 default gateway and the interface it is reached through. Blocking.
pub fn default_gateway() -> Option<(Ipv4Addr, String)> {
    imp::default_gateway()
}

/// (interface, MAC) of the local Ethernet-like interfaces, MAC lower case, all-zero ones left
/// out, in the order the OS lists them. Blocking.
pub fn interface_macs() -> Vec<(String, String)> {
    imp::interface_macs()
}

/// One ICMP echo to `ip`; the round trip when it answers within `timeout`, else `None`.
pub async fn ping(ip: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    imp::ping(ip, timeout).await
}

/// Reverse DNS of an IPv4 address (`socket.gethostbyaddr`): the name, or `None` when the
/// address has none. Blocking. (Addition to the contract: the C call differs per OS.)
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    imp::reverse_dns(ip)
}

/// A MAC written with `:` or `-` between six groups of one or two hex digits (macOS prints
/// `0:1a:2b:3:4:5`), as `aa:bb:cc:dd:ee:ff`; `None` when malformed or all-zero.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let groups: Vec<&str> = raw.trim().split([':', '-']).collect();
    if groups.len() != 6 || groups.iter().any(|g| g.is_empty() || g.len() > 2 || !g.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    let mac = groups.iter().map(|g| format!("{:0>2}", g.to_ascii_lowercase())).collect::<Vec<_>>().join(":");
    (mac != "00:00:00:00:00:00").then_some(mac)
}

/// The first `len` bytes of a hardware address as a MAC, when they are six (Windows tables).
#[cfg_attr(not(windows), allow(dead_code))]
fn mac_from_bytes(bytes: &[u8], len: usize) -> Option<String> {
    if len != 6 || bytes.len() < 6 {
        return None;
    }
    normalize_mac(&bytes[..6].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}

/// Broadcast and multicast MACs (group bit set) are not neighbours.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn is_unicast(mac: &str) -> bool {
    u8::from_str_radix(mac.get(..2).unwrap_or("ff"), 16).is_ok_and(|first| first & 0x01 == 0)
}

/// `getnameinfo(NI_NAMEREQD)` on Linux and macOS.
#[cfg(unix)]
fn unix_reverse_dns(ip: Ipv4Addr) -> Option<String> {
    // SAFETY: an all-zero sockaddr_in is valid; the fields every Unix has are set below
    // (macOS also has `sin_len`, which getnameinfo does not need when the length is passed).
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_addr = libc::in_addr { s_addr: u32::from(ip).to_be() };
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: the address and the output buffer are valid for the sizes passed
    let rc = unsafe {
        libc::getnameinfo(
            &address as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo wrote a NUL-terminated string into the buffer
    let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macs_are_normalised_to_lower_case_colons() {
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-0F").as_deref(), Some("aa:bb:cc:dd:ee:0f"));
        assert_eq!(normalize_mac("0:1a:2b:3:4:5").as_deref(), Some("00:1a:2b:03:04:05"));
        for bad in ["", "00:00:00:00:00:00", "0:0:0:0:0:0", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "aab:bb:cc:dd:ee:ff", "gg:bb:cc:dd:ee:ff", "(incomplete)"] {
            assert_eq!(normalize_mac(bad), None, "{bad}");
        }
        assert_eq!(mac_from_bytes(&[0x3c, 0x7c, 0x3f, 0xaa, 0xbb, 0xcc, 0, 0], 6).as_deref(), Some("3c:7c:3f:aa:bb:cc"));
        assert_eq!(mac_from_bytes(&[1, 2, 3, 4, 5, 6, 7, 8], 8), None);
        assert!(is_unicast("3c:7c:3f:aa:bb:cc") && !is_unicast("ff:ff:ff:ff:ff:ff") && !is_unicast("01:00:5e:00:00:fb"));
    }

    #[test]
    fn the_host_name_is_never_empty() {
        assert!(!hostname().is_empty());
        assert!(["linux", "windows", "macos"].contains(&OS));
    }
}
