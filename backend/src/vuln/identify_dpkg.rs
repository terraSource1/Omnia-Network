// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Debian / Ubuntu packages (session 19f). Omnia uses no Debian or Ubuntu vulnerability list (the
//! user's decision: their licence is unclear), so a `dpkg` package is matched only when it is one
//! of a short curated list of well-known upstream server programs, against NVD with the
//! **upstream** version. The distribution often fixes a CVE without changing the upstream
//! version (a backport), so every such finding is flagged `distro_may_have_patched`: a possible
//! false positive. Every other `dpkg` package stays "no source".

use super::identify::Candidate;
use super::version::{normalise, Scheme};
use regex::Regex;
use std::sync::LazyLock;

type Pairs = &'static [(&'static str, &'static str)];

/// Package name patterns and the NVD (vendor, product) names of the program; when NVD moved a
/// product to a new vendor name both are listed, and the matcher reads every one present.
const ALIASES: &[(&str, Pairs)] = &[
    (r"^openssh-(server|client)$", &[("openbsd", "openssh")]),
    (r"^nginx(-core|-full|-light|-extras)?$", &[("f5", "nginx"), ("nginx", "nginx")]),
    (r"^apache2(-bin)?$", &[("apache", "http_server")]),
    (r"^(openssl|libssl3|libssl3t64|libssl1\.1)$", &[("openssl", "openssl")]),
    (r"^sudo(-ldap)?$", &[("sudo_project", "sudo"), ("todd_miller", "sudo")]),
    (r"^bind9$", &[("isc", "bind")]),
    (r"^isc-dhcp-server$", &[("isc", "dhcp")]),
    (r"^postfix$", &[("postfix", "postfix")]),
    (r"^exim4-daemon-(light|heavy)$", &[("exim", "exim")]),
    (r"^dovecot-core$", &[("dovecot", "dovecot")]),
    (r"^samba$", &[("samba", "samba")]),
    (r"^rsync$", &[("samba", "rsync")]),
    (r"^mariadb-server(-[0-9.]+)?$", &[("mariadb", "mariadb")]),
    (r"^mysql-server-[0-9.]+$", &[("oracle", "mysql_server"), ("oracle", "mysql")]),
    (r"^postgresql-[0-9]+$", &[("postgresql", "postgresql")]),
    (r"^redis-server$", &[("redis", "redis"), ("redislabs", "redis")]),
    (r"^memcached$", &[("memcached", "memcached")]),
    (r"^haproxy$", &[("haproxy", "haproxy")]),
    (r"^squid$", &[("squid-cache", "squid")]),
    (r"^lighttpd$", &[("lighttpd", "lighttpd")]),
    (r"^vsftpd$", &[("vsftpd_project", "vsftpd")]),
    (r"^proftpd-(core|basic)$", &[("proftpd", "proftpd")]),
    (r"^tomcat[0-9]+$", &[("apache", "tomcat")]),
    (r"^php[0-9]+\.[0-9]+-common$", &[("php", "php")]),
    (r"^python3\.[0-9]+$", &[("python", "python")]),
    (r"^nodejs$", &[("nodejs", "node.js")]),
    (r"^openjdk-[0-9]+-jre-headless$", &[("oracle", "openjdk")]),
    (r"^curl$", &[("haxx", "curl")]),
    (r"^git$", &[("git-scm", "git")]),
    (r"^libc6$", &[("gnu", "glibc")]),
    (r"^openvpn$", &[("openvpn", "openvpn")]),
    (r"^mosquitto$", &[("eclipse", "mosquitto")]),
    (r"^snmpd$", &[("net-snmp", "net-snmp")]),
    (r"^xz-utils$", &[("tukaani", "xz")]),
    (r"^(polkitd|policykit-1)$", &[("polkit_project", "polkit")]),
    (r"^cups-daemon$", &[("openprinting", "cups"), ("apple", "cups")]),
];

static PATTERNS: LazyLock<Vec<(Regex, Pairs)>> =
    LazyLock::new(|| ALIASES.iter().filter_map(|(re, pairs)| Regex::new(re).ok().map(|re| (re, *pairs))).collect());

/// The NVD names of a Debian / Ubuntu package (`:arch` qualifier ignored), if it is on the list.
pub fn pairs(package: &str) -> Option<Pairs> {
    let name = package.trim().split(':').next().unwrap_or("").to_ascii_lowercase();
    PATTERNS.iter().find(|(re, _)| re.is_match(&name)).map(|(_, pairs)| *pairs)
}

/// The upstream version of a Debian version: no epoch `N:`, no Debian revision (after the last
/// `-`), the version after `+really` (a downgrade back to an older upstream), cut at `+dfsg`,
/// `+ds`, `~`, `ubuntu` and `deb`. `None` when nothing comparable is left.
pub fn upstream_version(raw: &str) -> Option<String> {
    let v = raw.trim();
    let v = match v.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => v,
    };
    let v = v.rsplit_once('-').map_or(v, |(upstream, _)| upstream);
    let v = v.find("+really").map_or(v, |at| &v[at + "+really".len()..]);
    let cut = ["+dfsg", "+ds", "~", "ubuntu", "deb"].iter().filter_map(|marker| v.find(marker)).min().unwrap_or(v.len());
    let v = v[..cut].trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    normalise(v).filter(|v| v.bytes().next().is_some_and(|b| b.is_ascii_digit()))
}

/// The candidate of a Debian / Ubuntu package: `Ok(None)` when the package is not on the list
/// (no source), `Err(())` when it is but its version cannot be read.
pub fn candidate(package: &str, version: &str) -> Result<Option<Candidate>, ()> {
    let Some(pairs) = pairs(package) else { return Ok(None) };
    let version = upstream_version(version).ok_or(())?;
    let pairs = pairs.iter().map(|(v, p)| (v.to_string(), p.to_string())).collect();
    Ok(Some(Candidate { part: "a", pairs, version, scheme: Scheme::Generic }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_versions() {
        for (raw, upstream) in [
            ("1:9.2p1-2+deb12u3", "9.2p1"),
            ("1:8.9p1-3ubuntu0.10", "8.9p1"),
            ("1.22.1-9", "1.22.1"),
            ("1.18.0-6ubuntu14.4", "1.18.0"),
            ("2.4.62-1~deb12u2", "2.4.62"),
            ("3.0.2-0ubuntu1.18", "3.0.2"),
            ("1.9.13p3-1+deb12u1", "1.9.13p3"),
            ("2:4.17.12+dfsg-0+deb12u1", "4.17.12"),
            ("18.19.1+dfsg-6ubuntu5", "18.19.1"),
            ("1:2.3.21+dfsg1-2ubuntu6", "2.3.21"),
            ("5:6.0.16-1ubuntu1", "6.0.16"),
            ("15.8-0+deb12u1", "15.8"),
            ("5.6.1+really5.4.5-1build0.1", "5.4.5"),
            ("12.4+deb12u7", "12.4"),
            ("1.2.3", "1.2.3"),
            ("2.4.58-1ubuntu8.4", "2.4.58"),
        ] {
            assert_eq!(upstream_version(raw).as_deref(), Some(upstream), "{raw}");
        }
        for bad in ["", "1:", "ubuntu1", "-1", "abc-1"] {
            assert_eq!(upstream_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_listed_programs_have_names() {
        assert_eq!(pairs("openssh-server"), Some(&[("openbsd", "openssh")][..]));
        assert_eq!(pairs("libssl3t64:amd64").map(|p| p[0]), Some(("openssl", "openssl")));
        assert_eq!(pairs("nginx-core").map(|p| p.len()), Some(2));
        assert_eq!(pairs("postgresql-15").map(|p| p[0].1), Some("postgresql"));
        assert_eq!(pairs("php8.2-common").map(|p| p[0].1), Some("php"));
        assert_eq!(pairs("python3.11").map(|p| p[0].1), Some("python"));
        assert_eq!(pairs("mysql-server-8.0").map(|p| p[0].1), Some("mysql_server"));
        for other in ["libxml2", "bash", "base-files", "python3.11-venv", "postgresql-client-15", "nginx-common", "openssh-sftp-server", ""] {
            assert_eq!(pairs(other), None, "{other}");
        }
        assert!(ALIASES.len() >= 30 && PATTERNS.len() == ALIASES.len(), "every pattern compiles");
    }

    #[test]
    fn candidates() {
        let c = candidate("openssh-server", "1:9.2p1-2+deb12u3").unwrap().unwrap();
        assert_eq!((c.part, c.version.as_str(), c.scheme), ("a", "9.2p1", Scheme::Generic));
        assert_eq!(candidate("libxml2", "2.9.14+dfsg-1.3~deb12u1"), Ok(None));
        assert_eq!(candidate("nginx", "ubuntu"), Err(()));
    }
}
