// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Listening ports and established TCP connections with their process (session 19f), every hour
//! and at start (`POST /api/endpoint/network`). Read-only and local: no packet is sent, no
//! payload is read, no name is looked up (addresses stay numbers).
//!
//! - Linux: `/proc/net/{tcp,tcp6,udp,udp6}`, the owning process through the `socket:[inode]`
//!   links of `/proc/<pid>/fd` and `/proc/<pid>/comm` (no external tool). A process the agent
//!   cannot see (another user's, when not run as root) stays unknown.
//! - macOS: `lsof -nP +c 0 -iTCP -sTCP:LISTEN|ESTABLISHED` and `-iUDP`, fixed arguments, field
//!   output (`-F`).
//! - Windows: `GetExtendedTcpTable` / `GetExtendedUdpTable` (IP Helper) and the process image name.
//!
//! The parsers are pure and built everywhere; only the gathering is behind `cfg`. Lists are cut at
//! the server's caps (`MAX_PORTS`, `MAX_CONNECTIONS`) and marked truncated.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]

use crate::protocol::{cap_text, Connection, ListeningPort, Network, OsRelease, SecurityUpdate, MAX_CONNECTIONS, MAX_PORTS};
use std::net::{Ipv4Addr, Ipv6Addr};

/// One socket as read from the OS, before the caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub proto: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// Listening (TCP `LISTEN`, unconnected UDP) or else an established TCP connection.
    pub listening: bool,
    /// Linux socket inode (0 elsewhere or unknown).
    pub inode: u64,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

/// Sockets kept within the caps.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Gathered {
    pub ports: Vec<Socket>,
    pub connections: Vec<Socket>,
    pub ports_truncated: bool,
    pub connections_truncated: bool,
}

impl Gathered {
    pub fn push(&mut self, socket: Socket) {
        let (list, cap, truncated) = if socket.listening {
            (&mut self.ports, MAX_PORTS, &mut self.ports_truncated)
        } else {
            (&mut self.connections, MAX_CONNECTIONS, &mut self.connections_truncated)
        };
        if list.len() < cap {
            list.push(socket);
        } else {
            *truncated = true;
        }
    }

    /// The message lists: sorted, the same port of the same process once.
    pub fn into_network(self, os: Option<OsRelease>, updates: Option<(Vec<SecurityUpdate>, bool)>, now: f64) -> Network {
        let mut ports: Vec<ListeningPort> = self
            .ports
            .into_iter()
            .map(|s| ListeningPort { proto: s.proto.to_string(), addr: s.local_addr, port: s.local_port, process: s.process, pid: s.pid })
            .collect();
        ports.sort_by(|a, b| (a.port, &a.proto, &a.addr, a.pid).cmp(&(b.port, &b.proto, &b.addr, b.pid)));
        ports.dedup_by(|a, b| (a.port, &a.proto, &a.addr, a.pid) == (b.port, &b.proto, &b.addr, b.pid));
        let mut connections: Vec<Connection> = self
            .connections
            .into_iter()
            .map(|s| Connection {
                proto: s.proto.to_string(),
                local_addr: s.local_addr,
                local_port: s.local_port,
                remote_addr: s.remote_addr,
                remote_port: s.remote_port,
                state: "ESTABLISHED".into(),
                process: s.process,
                pid: s.pid,
            })
            .collect();
        connections.sort_by(|a, b| (a.local_port, &a.remote_addr, a.remote_port).cmp(&(b.local_port, &b.remote_addr, b.remote_port)));
        let (security_updates, security_updates_truncated) = match updates {
            Some((list, truncated)) => (Some(list), truncated),
            None => (None, false),
        };
        Network {
            os,
            ports,
            ports_truncated: self.ports_truncated,
            connections,
            connections_truncated: self.connections_truncated,
            security_updates,
            security_updates_truncated,
            collected_at: now,
            server_checks: None,
        }
    }
}

// ---------------------------------------------------------------- Linux /proc/net (pure)

/// A `/proc/net` address: 8 hex digits (IPv4) or 32 (IPv6), each 32-bit word as the kernel prints
/// it (`%08X` of the word in host order), then `:` and the port in 4 hex digits.
pub fn parse_proc_addr(field: &str) -> Option<(String, u16)> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let text = match addr.len() {
        8 => Ipv4Addr::from(word(addr)?).to_string(),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(addr.get(i * 8..i * 8 + 8)?)?);
            }
            Ipv6Addr::from(bytes).to_string()
        }
        _ => return None,
    };
    Some((text, port))
}

const TCP_ESTABLISHED: &str = "01";
const TCP_LISTEN: &str = "0A";
/// Unconnected UDP sockets (`TCP_CLOSE` in the kernel's numbering) are the "listening" ones.
const UDP_UNCONNECTED: &str = "07";

/// One line of `/proc/net/{tcp,tcp6,udp,udp6}`: a listening socket or an established TCP
/// connection; anything else (header, other states, connected UDP, unreadable) is `None`.
pub fn parse_proc_line(line: &str, proto: &'static str) -> Option<Socket> {
    let f: Vec<&str> = line.split_whitespace().take(10).collect();
    if f.len() < 10 || !f[0].ends_with(':') {
        return None;
    }
    let tcp = proto.starts_with("tcp");
    let listening = match f[3] {
        TCP_LISTEN if tcp => true,
        TCP_ESTABLISHED if tcp => false,
        UDP_UNCONNECTED if !tcp => true,
        _ => return None,
    };
    let (local_addr, local_port) = parse_proc_addr(f[1])?;
    let (remote_addr, remote_port) = parse_proc_addr(f[2])?;
    if !tcp && remote_port != 0 {
        return None;
    }
    Some(Socket { proto, local_addr, local_port, remote_addr, remote_port, listening, inode: f[9].parse().ok()?, pid: None, process: None })
}

/// The inode of an fd link `socket:[12345]`.
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// `/etc/os-release`: `ID`, `VERSION_ID`, `PRETTY_NAME` (or `NAME`).
pub fn parse_os_release(text: &str) -> OsRelease {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(key).and_then(|r| r.strip_prefix('=')))
            .map(|v| cap_text(v.trim().trim_matches(['"', '\''])))
            .unwrap_or_default()
    };
    let pretty = get("PRETTY_NAME");
    OsRelease { id: get("ID"), version_id: get("VERSION_ID"), name: if pretty.is_empty() { get("NAME") } else { pretty } }
}

// ---------------------------------------------------------------- macOS lsof (pure)

/// One `lsof` endpoint: `*:22`, `127.0.0.1:631`, `[::1]:631`, `[fe80::1%lo0]:123`. The wildcard
/// becomes the family's any-address. `None` for `*:*` and anything unreadable.
pub fn parse_lsof_endpoint(text: &str, v6: bool) -> Option<(String, u16)> {
    let (addr, port) = text.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let addr = addr.trim_start_matches('[').trim_end_matches(']');
    let addr = if addr == "*" { if v6 { "::" } else { "0.0.0.0" } } else { addr };
    (!addr.is_empty()).then(|| (cap_text(addr), port))
}

/// `lsof -F pcPtn` field output: `p<pid>`, `c<command>`, then per file `f<fd>`, `t<IPv4|IPv6>`,
/// `P<TCP|UDP>`, `n<name>`. `listening`: the command asked for listening sockets (TCP LISTEN or
/// UDP); then a name with `->` (a connected UDP socket) is skipped. Otherwise only names with a
/// remote end are kept.
pub fn parse_lsof(text: &str, listening: bool) -> Vec<Socket> {
    let (mut pid, mut command, mut v6, mut tcp) = (None, None::<String>, false, true);
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(tag) = line.chars().next() else { continue };
        let value = &line[tag.len_utf8()..];
        match tag {
            'p' => {
                pid = value.parse::<u32>().ok().filter(|p| *p > 0);
                command = None;
            }
            'c' => command = Some(cap_text(value)).filter(|c| !c.is_empty()),
            't' => v6 = value == "IPv6",
            'P' => tcp = value == "TCP",
            'n' => {
                let proto = match (tcp, v6) {
                    (true, false) => "tcp",
                    (true, true) => "tcp6",
                    (false, false) => "udp",
                    (false, true) => "udp6",
                };
                let socket = match value.split_once("->") {
                    None if listening => parse_lsof_endpoint(value, v6).map(|(addr, port)| (addr, port, String::new(), 0)),
                    Some((local, remote)) if !listening && tcp => parse_lsof_endpoint(local, v6)
                        .zip(parse_lsof_endpoint(remote, v6))
                        .map(|((l, lp), (r, rp))| (l, lp, r, rp)),
                    _ => None,
                };
                if let Some((local_addr, local_port, remote_addr, remote_port)) = socket {
                    out.push(Socket { proto, local_addr, local_port, remote_addr, remote_port, listening, inode: 0, pid, process: command.clone() });
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------- gathering

/// The hourly report. `updates`: the cached result of the daily update query (Linux).
pub fn collect(updates: Option<(Vec<SecurityUpdate>, bool)>, now: f64) -> Network {
    let mut gathered = Gathered::default();
    for socket in os::sockets() {
        gathered.push(socket);
    }
    #[cfg(target_os = "linux")]
    linux::name_owners(&mut gathered);
    gathered.into_network(os::os_release(), updates, now)
}

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(windows)]
use win_net as os;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod os {
    pub fn sockets() -> Vec<super::Socket> {
        Vec::new()
    }

    pub fn os_release() -> Option<super::OsRelease> {
        None
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::io::{BufRead, BufReader};

    /// Lines read per `/proc/net` file at most (a busy server has tens of thousands of sockets;
    /// only the first ones within the caps are kept anyway).
    const MAX_LINES: usize = 200_000;
    /// fd links looked at at most, over all processes.
    const MAX_FDS: usize = 500_000;

    pub fn sockets() -> Vec<Socket> {
        let mut out = Vec::new();
        let mut kept = (0usize, 0usize);
        for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6")] {
            let Ok(file) = std::fs::File::open(path) else { continue };
            for line in BufReader::new(file).lines().take(MAX_LINES).map_while(Result::ok) {
                let Some(socket) = parse_proc_line(&line, proto) else { continue };
                // one past each cap is enough for the truncated flag: never hold more
                let count = if socket.listening { &mut kept.0 } else { &mut kept.1 };
                if *count > if socket.listening { MAX_PORTS } else { MAX_CONNECTIONS } {
                    continue;
                }
                *count += 1;
                out.push(socket);
            }
        }
        out
    }

    /// Fills `pid` and `process` of the kept sockets from the `socket:[inode]` fd links.
    pub fn name_owners(gathered: &mut Gathered) {
        let wanted: HashSet<u64> = gathered.ports.iter().chain(&gathered.connections).map(|s| s.inode).filter(|i| *i != 0).collect();
        let owners = owners(&wanted);
        for socket in gathered.ports.iter_mut().chain(gathered.connections.iter_mut()) {
            if let Some((pid, name)) = owners.get(&socket.inode) {
                socket.pid = Some(*pid);
                socket.process = name.clone();
            }
        }
    }

    fn owners(wanted: &HashSet<u64>) -> HashMap<u64, (u32, Option<String>)> {
        let mut out = HashMap::new();
        let Ok(procs) = std::fs::read_dir("/proc") else { return out };
        let mut seen = 0usize;
        for entry in procs.flatten() {
            if out.len() == wanted.len() {
                break;
            }
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            // another user's process without root: not readable, its sockets stay unknown
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
            let mut name: Option<Option<String>> = None;
            for fd in fds.flatten() {
                seen += 1;
                if seen > MAX_FDS {
                    return out;
                }
                let Some(inode) = std::fs::read_link(fd.path()).ok().and_then(|l| l.to_str().and_then(socket_inode)) else { continue };
                if wanted.contains(&inode) && !out.contains_key(&inode) {
                    let name = name.get_or_insert_with(|| std::fs::read_to_string(entry.path().join("comm")).ok().map(|c| cap_text(&c)).filter(|c| !c.is_empty()));
                    out.insert(inode, (pid, name.clone()));
                }
            }
        }
        out
    }

    pub fn os_release() -> Option<OsRelease> {
        std::fs::read_to_string("/etc/os-release").ok().map(|t| parse_os_release(&t))
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use crate::collect::cmd;

    const LSOF: &str = "/usr/sbin/lsof";

    fn run(args: &[&str], listening: bool) -> Vec<Socket> {
        cmd::run(std::path::Path::new(LSOF), args, cmd::TIMEOUT).map(|o| parse_lsof(&o.stdout, listening)).unwrap_or_default()
    }

    pub fn sockets() -> Vec<Socket> {
        let mut out = run(&["-nP", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-FpcPtn"], true);
        out.extend(run(&["-nP", "+c", "0", "-iUDP", "-FpcPtn"], true));
        out.extend(run(&["-nP", "+c", "0", "-iTCP", "-sTCP:ESTABLISHED", "-FpcPtn"], false));
        out
    }

    pub fn os_release() -> Option<OsRelease> {
        None
    }
}

/// Windows: IP Helper tables with the owning PID. Not compiled on the Linux build machine.
#[cfg(windows)]
mod win_net {
    use super::*;
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const STATE_LISTEN: u32 = 2;
    const STATE_ESTABLISHED: u32 = 5;

    // the row layouts of MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    // MIB_UDP6ROW_OWNER_PID; each table is a u32 count followed by the rows
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp4 { state: u32, local: u32, local_port: u32, remote: u32, remote_port: u32, pid: u32 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Tcp6 { local: [u8; 16], local_scope: u32, local_port: u32, remote: [u8; 16], remote_scope: u32, remote_port: u32, state: u32, pid: u32 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp4 { local: u32, local_port: u32, pid: u32 }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Udp6 { local: [u8; 16], local_scope: u32, local_port: u32, pid: u32 }

    fn table(fetch: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Vec<u32> {
        let mut buf: Vec<u32> = vec![0; 4096];
        for _ in 0..4 {
            let mut size = (buf.len() * 4) as u32;
            match fetch(buf.as_mut_ptr().cast(), &mut size) {
                0 => return buf,
                ERROR_INSUFFICIENT_BUFFER => buf = vec![0; (size as usize).div_ceil(4) + 1024],
                _ => break,
            }
        }
        Vec::new()
    }

    fn rows<T: Copy>(buf: &[u32]) -> Vec<T> {
        let fit = buf.len().saturating_sub(1) * 4 / std::mem::size_of::<T>();
        let n = (buf.first().copied().unwrap_or(0) as usize).min(fit);
        // SAFETY: the rows (u32-aligned) start right after the count and `n` of them fit in `buf`.
        unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<T>(), n) }.to_vec()
    }

    /// The port lives in the low 16 bits, in network byte order.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    fn v4(raw: u32) -> String {
        Ipv4Addr::from(raw.to_ne_bytes()).to_string()
    }

    fn v6(raw: [u8; 16]) -> String {
        Ipv6Addr::from(raw).to_string()
    }

    fn socket(proto: &'static str, local: (String, u16), remote: (String, u16), listening: bool, pid: u32) -> Socket {
        Socket { proto, local_addr: local.0, local_port: local.1, remote_addr: remote.0, remote_port: remote.1, listening, inode: 0, pid: (pid > 0).then_some(pid), process: None }
    }

    fn tcp_kind(state: u32) -> Option<bool> {
        match state {
            STATE_LISTEN => Some(true),
            STATE_ESTABLISHED => Some(false),
            _ => None,
        }
    }

    fn image_name(pid: u32) -> Option<String> {
        if pid == 4 {
            return Some("System".into());
        }
        // SAFETY: a query-only handle, closed below; `buf` holds `len` UTF-16 units.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize])).and_then(|p| p.rsplit('\\').next().map(cap_text))
        }
    }

    pub fn sockets() -> Vec<Socket> {
        let mut out = Vec::new();
        // SAFETY (each call): the buffer and its size come from `table`.
        let t4 = table(|p, s| unsafe { GetExtendedTcpTable(p, s, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) });
        out.extend(rows::<Tcp4>(&t4).into_iter().filter_map(|r| {
            tcp_kind(r.state).map(|l| socket("tcp", (v4(r.local), port(r.local_port)), (v4(r.remote), port(r.remote_port)), l, r.pid))
        }));
        let t6 = table(|p, s| unsafe { GetExtendedTcpTable(p, s, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) });
        out.extend(rows::<Tcp6>(&t6).into_iter().filter_map(|r| {
            tcp_kind(r.state).map(|l| socket("tcp6", (v6(r.local), port(r.local_port)), (v6(r.remote), port(r.remote_port)), l, r.pid))
        }));
        let u4 = table(|p, s| unsafe { GetExtendedUdpTable(p, s, 0, AF_INET, UDP_TABLE_OWNER_PID, 0) });
        out.extend(rows::<Udp4>(&u4).into_iter().map(|r| socket("udp", (v4(r.local), port(r.local_port)), ("0.0.0.0".into(), 0), true, r.pid)));
        let u6 = table(|p, s| unsafe { GetExtendedUdpTable(p, s, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0) });
        out.extend(rows::<Udp6>(&u6).into_iter().map(|r| socket("udp6", (v6(r.local), port(r.local_port)), ("::".into(), 0), true, r.pid)));
        let mut names: HashMap<u32, Option<String>> = HashMap::new();
        for s in &mut out {
            if let Some(pid) = s.pid {
                s.process = names.entry(pid).or_insert_with(|| image_name(pid)).clone();
            }
        }
        out
    }

    pub fn os_release() -> Option<OsRelease> {
        None
    }
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
