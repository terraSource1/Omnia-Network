// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Preparing a Linux server for the SSH inventory (session 20a-ssh, part A).
//!
//! - `parse_from`: the address list the server sees Omnia from (`from=` of the authorized_keys
//!   line). Behind NAT, a port forward, a VPN or a tunnel it is not Omnia's own LAN address, so an
//!   Admin can change it: a default per installation (`FROM_KEY`) and optionally one per host.
//!   Only IPv4/IPv6 addresses and CIDR networks, comma separated: nothing that could end the
//!   quoting of the line or of the shell block.
//! - `prepare_block`: the ready-to-paste POSIX `sh` block per family that creates the account
//!   `omnia-inventory` with no usable password, its `.ssh` folder (700) and `authorized_keys`
//!   (600) holding exactly Omnia's line, and prints the file's fingerprint. Idempotent; it never
//!   adds the account to sudo or wheel.
//! - `probe` and `explain`: what "Test connection" says when ssh failed: the port is closed, the
//!   port answers but not with an SSH banner (a forward or proxy pointing at nothing), or the key
//!   was refused.

use super::ssh::SshError;
use super::ssh_hosts::{Host, AUTH_PASSWORD};
use ipnet::IpNet;
use sqlx::SqlitePool;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// The installation's default `from=` value (`system_settings`); empty or missing: the detected address.
pub const FROM_KEY: &str = "ssh_inventory_from";
/// The account the preparation block creates (the host form suggests it).
pub const ACCOUNT: &str = "omnia-inventory";
const FROM_MAX_CHARS: usize = 512;
const FROM_MAX_ENTRIES: usize = 16;
const CONNECT_WAIT: Duration = Duration::from_secs(5);
const BANNER_WAIT: Duration = Duration::from_secs(5);
/// Bytes read at most while waiting for the `SSH-` line (RFC 4253 allows lines before it).
const BANNER_MAX_BYTES: usize = 1024;
/// Resolved addresses tried at most by one probe.
const PROBE_MAX_ADDRESSES: usize = 4;

/// The `from=` list as Omnia writes it: addresses and networks (host bits zero, as sshd requires),
/// comma separated, no spaces, no duplicates. `Err("invalid_from")` for anything else, empty included.
pub fn parse_from(raw: &str) -> Result<String, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > FROM_MAX_CHARS {
        return Err("invalid_from");
    }
    let mut entries: Vec<String> = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        let normalized = if entry.contains('/') {
            let net: IpNet = entry.parse().map_err(|_| "invalid_from")?;
            if net.trunc() != net {
                return Err("invalid_from");
            }
            net.to_string()
        } else {
            entry.parse::<IpAddr>().map_err(|_| "invalid_from")?.to_string()
        };
        if !entries.contains(&normalized) {
            entries.push(normalized);
        }
    }
    if entries.len() > FROM_MAX_ENTRIES {
        return Err("invalid_from");
    }
    Ok(entries.join(","))
}

/// The stored default, if it is still a valid list.
pub async fn default_from(pool: &SqlitePool) -> Option<String> {
    crate::winrm::setting(pool, FROM_KEY).await.filter(|v| !v.trim().is_empty()).and_then(|v| parse_from(&v).ok())
}

/// The families the preparation block is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Debian,
    Rhel,
    Alpine,
}

impl Family {
    pub const ALL: [Family; 3] = [Family::Debian, Family::Rhel, Family::Alpine];

    pub fn code(self) -> &'static str {
        match self {
            Family::Debian => "debian",
            Family::Rhel => "rhel",
            Family::Alpine => "alpine",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Family::Debian => "Debian/Ubuntu",
            Family::Rhel => "RHEL/Rocky/Alma",
            Family::Alpine => "Alpine",
        }
    }

    /// Creates the account once (a home folder, `/bin/sh`: the fixed commands run through the
    /// login shell) and leaves it with no usable password. `*` rather than `!`: sshd without
    /// PAM (Alpine) refuses even key logins to an account locked with `!`.
    fn account_lines(self) -> &'static str {
        match self {
            Family::Debian | Family::Rhel => {
                "id -u omnia-inventory >/dev/null 2>&1 || useradd -m -s /bin/sh omnia-inventory\nusermod -p '*' omnia-inventory\n"
            }
            Family::Alpine => {
                "id -u omnia-inventory >/dev/null 2>&1 || adduser -D -s /bin/sh omnia-inventory\nprintf '%s\\n' 'omnia-inventory:*' | chpasswd -e\n"
            }
        }
    }

    /// SELinux labels the new `.ssh` folder only after `restorecon` (RHEL family).
    fn extra_lines(self) -> &'static str {
        match self {
            Family::Rhel => "if command -v restorecon >/dev/null 2>&1; then restorecon -R \"$H/.ssh\"; fi\n",
            Family::Debian | Family::Alpine => "",
        }
    }
}

/// The block to paste as root. Runs in a subshell with `set -e`: it stops at the first failing
/// command without closing the Admin's shell. `authorized_line` is put between single quotes, so
/// a line holding a single quote or a control character is refused (`parse_from` never lets one
/// through).
pub fn prepare_block(family: Family, authorized_line: &str) -> Result<String, &'static str> {
    if authorized_line.is_empty() || authorized_line.contains(['\'', '\\']) || authorized_line.chars().any(char::is_control) {
        return Err("invalid_from");
    }
    Ok(format!(
        "# Omnia – {ACCOUNT} – {label}\n(\nset -e\n{account}H=~{ACCOUNT}\ntest -d \"$H\"\nG=$(id -gn {ACCOUNT})\n\
         install -d -m 700 -o {ACCOUNT} -g \"$G\" \"$H/.ssh\"\n\
         printf '%s\\n' '{authorized_line}' > \"$H/.ssh/authorized_keys\"\n\
         chown {ACCOUNT}:\"$G\" \"$H/.ssh\" \"$H/.ssh/authorized_keys\"\n\
         chmod 700 \"$H/.ssh\"\nchmod 600 \"$H/.ssh/authorized_keys\"\n{extra}\
         ssh-keygen -lf \"$H/.ssh/authorized_keys\"\n)\n",
        label = family.label(),
        account = family.account_lines(),
        extra = family.extra_lines(),
    ))
}

/// What a plain TCP connection to the SSH port found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// The port answered with an `SSH-` line.
    Ssh,
    /// The port accepted the connection but sent no `SSH-` line (closed it, stayed silent or sent something else).
    NoBanner,
    /// Connection refused or no answer in time.
    PortClosed,
    /// The name did not resolve, or the network refused the route.
    Unreachable,
}

fn banner_seen(read: &[u8]) -> bool {
    read.split(|b| *b == b'\n').any(|line| line.starts_with(b"SSH-"))
}

async fn read_banner(mut stream: tokio::net::TcpStream, wait: Duration) -> Probe {
    let mut read = Vec::new();
    let mut chunk = [0u8; 256];
    let deadline = tokio::time::Instant::now() + wait;
    while read.len() < BANNER_MAX_BYTES {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                read.extend_from_slice(&chunk[..n]);
                if banner_seen(&read) {
                    return Probe::Ssh;
                }
            }
            _ => break,
        }
    }
    Probe::NoBanner
}

pub async fn probe(address: &str, port: u16) -> Probe {
    probe_with(address, port, CONNECT_WAIT, BANNER_WAIT).await
}

async fn probe_with(address: &str, port: u16, connect_wait: Duration, banner_wait: Duration) -> Probe {
    let addresses: Vec<std::net::SocketAddr> = match tokio::time::timeout(connect_wait, tokio::net::lookup_host((address, port))).await {
        Ok(Ok(found)) => found.take(PROBE_MAX_ADDRESSES).collect(),
        _ => return Probe::Unreachable,
    };
    let mut outcome = Probe::Unreachable;
    for target in addresses {
        match tokio::time::timeout(connect_wait, tokio::net::TcpStream::connect(target)).await {
            Ok(Ok(stream)) => return read_banner(stream, banner_wait).await,
            Ok(Err(e)) if e.kind() != std::io::ErrorKind::ConnectionRefused => {}
            // refused, or no answer in time
            _ => outcome = Probe::PortClosed,
        }
    }
    outcome
}

/// The code "Test connection" answers for a failed step, finer than the collection's: a
/// connection failure is probed once more to tell a closed port from a port without SSH, and a
/// refused key (key authentication) gets the code whose hint names `from=`, the quotes and the
/// permissions. Every other error keeps its code.
pub async fn explain(error: SshError, host: &Host) -> &'static str {
    match error {
        SshError::Unreachable | SshError::Timeout => match probe(&host.address, host.port).await {
            Probe::PortClosed => "port_closed",
            Probe::NoBanner => "no_ssh_banner",
            Probe::Ssh | Probe::Unreachable => error.code(),
        },
        SshError::AuthFailed if host.auth != AUTH_PASSWORD => "auth_refused",
        other => other.code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const LINE: &str = "restrict,from=\"192.0.2.1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA omnia-inventory";

    #[test]
    fn from_accepts_addresses_and_networks_only() {
        assert_eq!(parse_from("192.0.2.1"), Ok("192.0.2.1".into()));
        assert_eq!(parse_from(" 192.168.122.1 , 10.8.0.0/24,2001:db8::/32 "), Ok("192.168.122.1,10.8.0.0/24,2001:db8::/32".into()));
        assert_eq!(parse_from("192.0.2.1,192.0.2.1"), Ok("192.0.2.1".into()), "a duplicate counts once");
        assert_eq!(parse_from("2001:DB8::5"), Ok("2001:db8::5".into()));
        for bad in [
            "",
            "  ",
            "10.0.0.1\" ssh-rsa AAAA",
            "10.0.0.1' ; rm -rf / ; '",
            "10.0.0.1,",
            ",10.0.0.1",
            "10.0.0.1 10.0.0.2",
            "omnia.lan",
            "*.lan",
            "!10.0.0.1",
            "10.0.0.5/24",
            "10.0.0.0/33",
            "fe80::1%eth0",
            "10.0.0.1\n10.0.0.2",
            "$(id)",
            "`id`",
        ] {
            assert_eq!(parse_from(bad), Err("invalid_from"), "{bad:?}");
        }
        let many = (1..=17).map(|n| format!("192.0.2.{n}")).collect::<Vec<_>>().join(",");
        assert_eq!(parse_from(&many), Err("invalid_from"));
        assert_eq!(parse_from(&"1".repeat(600)), Err("invalid_from"));
    }

    #[test]
    fn every_family_writes_the_same_steps_with_its_own_tools() {
        for family in Family::ALL {
            let block = prepare_block(family, LINE).unwrap();
            // the same input gives the same text, and running it twice changes nothing more
            assert_eq!(block, prepare_block(family, LINE).unwrap());
            assert!(block.contains("id -u omnia-inventory >/dev/null 2>&1 || "), "{family:?}: created once");
            assert!(block.contains(&format!("printf '%s\\n' '{LINE}' > \"$H/.ssh/authorized_keys\"\n")), "{family:?}: the line, quoted, replacing the file");
            assert!(!block.contains(">>"), "{family:?}: never appended");
            assert!(block.contains("install -d -m 700 -o omnia-inventory -g \"$G\" \"$H/.ssh\"\n"));
            assert!(block.contains("chmod 600 \"$H/.ssh/authorized_keys\"\n") && block.contains("chown omnia-inventory:\"$G\" "));
            assert!(block.trim_end().ends_with("ssh-keygen -lf \"$H/.ssh/authorized_keys\"\n)"), "{family:?}: the fingerprint last");
            assert!(block.starts_with(&format!("# Omnia – omnia-inventory – {}\n(\nset -e\n", family.label())));
            // no privileges, no bash
            for forbidden in ["sudo", "wheel", "-G", "usermod -a", "gpasswd", "bash", "[[", "passwd -d", "visudo"] {
                assert!(!block.contains(forbidden), "{family:?} contains {forbidden}");
            }
        }
        let debian = prepare_block(Family::Debian, LINE).unwrap();
        assert!(debian.contains("useradd -m -s /bin/sh omnia-inventory\nusermod -p '*' omnia-inventory\n") && !debian.contains("restorecon"));
        let rhel = prepare_block(Family::Rhel, LINE).unwrap();
        assert!(rhel.contains("useradd -m -s /bin/sh") && rhel.contains("restorecon -R \"$H/.ssh\""));
        let alpine = prepare_block(Family::Alpine, LINE).unwrap();
        assert!(alpine.contains("adduser -D -s /bin/sh omnia-inventory\n") && alpine.contains("'omnia-inventory:*' | chpasswd -e"));
        assert!(!alpine.contains("useradd") && !alpine.contains("usermod"));
    }

    #[test]
    fn a_line_that_could_break_the_quoting_is_refused() {
        for bad in ["", "restrict,from=\"10.0.0.1' ; id ; '\" ssh-ed25519 AAAA", "a\nb", "a\\'b", "a\u{7}"] {
            for family in Family::ALL {
                assert_eq!(prepare_block(family, bad), Err("invalid_from"), "{bad:?}");
            }
        }
    }

    const QUICK: Duration = Duration::from_millis(400);

    async fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    #[tokio::test]
    async fn the_probe_tells_a_closed_port_from_a_port_without_ssh() {
        // nothing listening: refused
        let (closed, port) = listener().await;
        drop(closed);
        assert_eq!(probe_with("127.0.0.1", port, QUICK, QUICK).await, Probe::PortClosed);

        // a listener that accepts and sends nothing (a forward pointing at a silent service)
        let (silent, port) = listener().await;
        let hold = tokio::spawn(async move {
            let (socket, _) = silent.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(socket);
        });
        assert_eq!(probe_with("127.0.0.1", port, QUICK, QUICK).await, Probe::NoBanner);
        hold.abort();

        // accepts and closes at once
        let (closing, port) = listener().await;
        tokio::spawn(async move { drop(closing.accept().await.unwrap()) });
        assert_eq!(probe_with("127.0.0.1", port, QUICK, QUICK).await, Probe::NoBanner);

        // something else answers (a web server behind the forward)
        let (web, port) = listener().await;
        tokio::spawn(async move {
            let (mut socket, _) = web.accept().await.unwrap();
            let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        assert_eq!(probe_with("127.0.0.1", port, QUICK, QUICK).await, Probe::NoBanner);

        // an SSH server, also after other lines (RFC 4253 4.2)
        for banner in [&b"SSH-2.0-OpenSSH_9.6\r\n"[..], &b"Welcome\r\nSSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"[..]] {
            let (ssh, port) = listener().await;
            tokio::spawn(async move {
                let (mut socket, _) = ssh.accept().await.unwrap();
                let _ = socket.write_all(banner).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            });
            assert_eq!(probe_with("127.0.0.1", port, QUICK, QUICK).await, Probe::Ssh);
        }

        // a name that cannot resolve (`.invalid` never does, RFC 6761)
        assert_eq!(probe_with("omnia-probe.invalid", 22, QUICK, QUICK).await, Probe::Unreachable);
    }

    #[test]
    fn the_banner_must_start_a_line() {
        assert!(banner_seen(b"SSH-2.0-x\r\n") && banner_seen(b"hello\r\nSSH-1.99-x"));
        assert!(!banner_seen(b"xSSH-2.0") && !banner_seen(b"") && !banner_seen(b"SS"));
    }
}
