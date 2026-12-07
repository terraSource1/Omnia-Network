// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows: the IP Helper API (`iphlpapi.dll`), no admin rights, no driver, no Npcap.
//! `GetIpNetTable2` (neighbour table), `GetAdaptersAddresses` (interfaces, MACs, gateways),
//! `IcmpSendEcho2` (one echo), `GetComputerNameExW` and `GetNameInfoW`.

use super::{is_unicast, mac_from_bytes, ArpEntry};
use ::windows::core::PWSTR;
use ::windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use ::windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpNetTable2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, ICMP_ECHO_REPLY, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    IP_SUCCESS, MIB_IPNET_TABLE2,
};
use ::windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use ::windows::Win32::Networking::WinSock::{
    socklen_t, GetNameInfoW, NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR,
    SOCKADDR_IN,
};
use ::windows::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const OS: &str = "windows";

/// First size tried for the adapter list; it grows to what Windows asks for (at most 3 tries).
const ADAPTER_BUFFER_BYTES: u32 = 16 * 1024;
const ADAPTER_TRIES: usize = 3;
const ECHO_PAYLOAD: [u8; 32] = [0x61; 32];

pub fn hostname() -> String {
    let mut size = 0u32;
    // SAFETY: a size query with no buffer; Windows writes the needed length (with the NUL) to `size`.
    let _ = unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, None, &mut size) };
    if size == 0 || size > 1024 {
        return String::new();
    }
    let mut buf = vec![0u16; size as usize];
    // SAFETY: `buf` holds `size` UTF-16 units; on success `size` is the length without the NUL.
    if unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut size) }.is_err() {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())])
}

/// One adapter of `GetAdaptersAddresses` (IPv4 view).
struct Adapter {
    index: u32,
    name: String,
    mac: Option<String>,
    up: bool,
    loopback: bool,
    metric: u32,
    gateways: Vec<Ipv4Addr>,
}

/// An IPv4 address out of a `SOCKADDR` pointer, when it is one.
///
/// # Safety
/// `sa` is null or points to a socket address of at least `SOCKADDR_IN`'s size when its family is AF_INET.
unsafe fn ipv4_of(sa: *const SOCKADDR) -> Option<Ipv4Addr> {
    if sa.is_null() || unsafe { (*sa).sa_family }.0 != AF_INET.0 {
        return None;
    }
    let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
    Some(Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes()))
}

fn adapters() -> Vec<Adapter> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size = ADAPTER_BUFFER_BYTES;
    for _ in 0..ADAPTER_TRIES {
        // u64 elements: the list holds pointers and must be 8-byte aligned
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: `buf` is writable for at least `size` bytes and aligned for the structure.
        let rc = unsafe { GetAdaptersAddresses(AF_INET.0 as u32, flags, None, Some(first), &mut size) };
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if rc != NO_ERROR.0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut node = first as *const IP_ADAPTER_ADDRESSES_LH;
        while !node.is_null() {
            // SAFETY: Windows filled a linked list inside `buf`, which outlives this loop.
            let a = unsafe { &*node };
            let name = if a.FriendlyName.is_null() { String::new() } else { unsafe { a.FriendlyName.to_string() }.unwrap_or_default() };
            let mut gateways = Vec::new();
            let mut gw = a.FirstGatewayAddress;
            while !gw.is_null() {
                // SAFETY: as above, a node of the same list
                let g = unsafe { &*gw };
                if let Some(ip) = unsafe { ipv4_of(g.Address.lpSockaddr) } {
                    gateways.push(ip);
                }
                gw = g.Next;
            }
            out.push(Adapter {
                // SAFETY: both union views hold the same IfIndex
                index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                name,
                mac: mac_from_bytes(&a.PhysicalAddress, a.PhysicalAddressLength as usize),
                up: a.OperStatus.0 == IfOperStatusUp.0,
                loopback: a.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                metric: a.Ipv4Metric,
                gateways,
            });
            node = a.Next;
        }
        return out;
    }
    Vec::new()
}

pub fn arp_table() -> Vec<ArpEntry> {
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: Windows allocates the table and stores its address in `table`.
    let rc = unsafe { GetIpNetTable2(AF_INET, &mut table) };
    if rc.0 != NO_ERROR.0 || table.is_null() {
        return Vec::new();
    }
    let names: HashMap<u32, String> = adapters().into_iter().map(|a| (a.index, a.name)).collect();
    let live = [NlnsReachable.0, NlnsStale.0, NlnsDelay.0, NlnsProbe.0, NlnsPermanent.0];
    // SAFETY: the table holds NumEntries rows right after its header until FreeMibTable.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let out = rows
        .iter()
        .filter(|row| live.contains(&row.State.0))
        .filter_map(|row| {
            // SAFETY: the Ipv4 view is read only when the family says AF_INET
            let ip = unsafe {
                if row.Address.si_family.0 != AF_INET.0 {
                    return None;
                }
                Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
            };
            let mac = mac_from_bytes(&row.PhysicalAddress, row.PhysicalAddressLength as usize).filter(|m| is_unicast(m))?;
            Some(ArpEntry { ip, mac, iface: names.get(&row.InterfaceIndex).cloned().unwrap_or_default() })
        })
        .collect();
    // SAFETY: `table` came from GetIpNetTable2 and is freed once
    unsafe { FreeMibTable(table as *const c_void) };
    out
}

/// The gateway of the connected adapter with the lowest IPv4 metric.
pub fn default_gateway() -> Option<(Ipv4Addr, String)> {
    adapters()
        .into_iter()
        .filter(|a| a.up && !a.loopback)
        .filter_map(|a| a.gateways.iter().copied().find(|g| !g.is_unspecified()).map(|g| (a.metric, g, a.name)))
        .min_by_key(|(metric, _, _)| *metric)
        .map(|(_, gateway, name)| (gateway, name))
}

pub fn interface_macs() -> Vec<(String, String)> {
    adapters().into_iter().filter(|a| !a.loopback).filter_map(|a| Some((a.name, a.mac?))).collect()
}

/// One `IcmpSendEcho2` (blocking, so on the blocking pool); the round trip as measured here.
fn echo(ip: Ipv4Addr, timeout_ms: u32) -> Option<Duration> {
    // SAFETY: plain handle creation; closed below
    let handle = unsafe { IcmpCreateFile() }.ok()?;
    let reply_bytes = std::mem::size_of::<ICMP_ECHO_REPLY>() + ECHO_PAYLOAD.len() + 8 + 128;
    let mut reply = vec![0u64; reply_bytes.div_ceil(8)];
    let started = Instant::now();
    // SAFETY: payload and reply buffers are valid for the sizes passed; no event or APC, so the call
    // returns when the reply arrives or the timeout passes.
    let count = unsafe {
        IcmpSendEcho2(
            handle,
            None,
            None,
            None,
            u32::from_ne_bytes(ip.octets()),
            ECHO_PAYLOAD.as_ptr() as *const c_void,
            ECHO_PAYLOAD.len() as u16,
            None,
            reply.as_mut_ptr() as *mut c_void,
            (reply.len() * 8) as u32,
            timeout_ms,
        )
    };
    let elapsed = started.elapsed();
    // SAFETY: the handle came from IcmpCreateFile
    let _ = unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY (aligned: u64 buffer)
    let first = unsafe { &*(reply.as_ptr() as *const ICMP_ECHO_REPLY) };
    (first.Status == IP_SUCCESS).then_some(elapsed)
}

pub async fn ping(ip: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).max(1);
    let task = tokio::task::spawn_blocking(move || echo(ip, timeout_ms));
    // IcmpSendEcho2 keeps its own timeout; this one only guards against a stuck call
    tokio::time::timeout(timeout + Duration::from_millis(500), task).await.ok()?.ok()?
}

/// Winsock must be started before `GetNameInfoW`; std starts it with its first socket.
fn ensure_winsock() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    });
}

pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    ensure_winsock();
    let address = SOCKADDR_IN { sin_family: AF_INET, sin_port: 0, sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } }, sin_zero: [0; 8] };
    let mut host = [0u16; 1025];
    // SAFETY: the address and the output buffer are valid for the sizes passed
    let rc = unsafe {
        GetNameInfoW(
            &address as *const SOCKADDR_IN as *const SOCKADDR,
            socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
            Some(&mut host),
            None,
            NI_NAMEREQD as i32,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = host.iter().position(|&c| c == 0).unwrap_or(host.len());
    let name = String::from_utf16_lossy(&host[..len]);
    (!name.is_empty()).then_some(name)
}
