// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Packages with a security update waiting (session 19f), read from the output of the daily update
//! query the posture already runs (`apt-get -s upgrade`) or of `dnf -q updateinfo list --security`.
//! Pure parsers, built everywhere: only what the package manager itself marks as security, never
//! a guess. Lines that do not read cleanly are skipped.

use crate::protocol::{cap_text, SecurityUpdate, MAX_SECURITY_UPDATES};

/// The list cut at `MAX_SECURITY_UPDATES`, and whether it was cut.
fn capped(items: impl Iterator<Item = SecurityUpdate>) -> (Vec<SecurityUpdate>, bool) {
    let mut out = Vec::new();
    for item in items {
        if out.len() == MAX_SECURITY_UPDATES {
            return (out, true);
        }
        out.push(item);
    }
    (out, false)
}

/// One `apt-get -s upgrade` line: `Inst pkg [installed] (new origin, origin [arch])`. Security
/// only when one of the origins is a security pocket (`noble-security`, `Debian-Security:12/...`).
pub fn parse_apt_inst(line: &str) -> Option<SecurityUpdate> {
    let rest = line.strip_prefix("Inst ")?;
    let package = rest.split_whitespace().next()?;
    let after_name = &rest[package.len()..];
    let (open, close) = (after_name.find('(')?, after_name.rfind(')')?);
    if close < open {
        return None;
    }
    let installed = match (after_name.trim_start().strip_prefix('['), after_name.find(']')) {
        (Some(_), Some(end)) if end < open => after_name[..end].trim().trim_start_matches('[').trim(),
        _ => "",
    };
    let inside = &after_name[open + 1..close];
    // drop the trailing "[amd64]"
    let inside = inside.rfind(" [").map_or(inside, |i| &inside[..i]).trim();
    let (available, origins) = inside.split_once(' ')?;
    let origin = origins.split(',').map(str::trim).find(|o| o.to_ascii_lowercase().contains("-security"))?;
    Some(SecurityUpdate { package: cap_text(package), installed: cap_text(installed), available: cap_text(available), origin: cap_text(origin) })
}

pub fn parse_apt_security(out: &str) -> (Vec<SecurityUpdate>, bool) {
    capped(out.lines().filter_map(parse_apt_inst))
}

const RPM_ARCHES: [&str; 9] = ["x86_64", "aarch64", "noarch", "i686", "i386", "armv7hl", "ppc64le", "s390x", "riscv64"];

/// `name-[epoch:]version-release.arch` → (name, `[epoch:]version-release`).
pub fn split_nevra(nevra: &str) -> Option<(&str, &str)> {
    let (rest, arch) = nevra.rsplit_once('.')?;
    if !RPM_ARCHES.contains(&arch) {
        return None;
    }
    let (name_version, _release) = rest.rsplit_once('-')?;
    let (name, _version) = name_version.rsplit_once('-')?;
    (!name.is_empty()).then(|| (name, &rest[name.len() + 1..]))
}

/// One `dnf -q updateinfo list --security` line: dnf 4 `RHSA-2024:1234 Important/Sec. pkg-1:3.0-1.el9.x86_64`,
/// dnf 5 `FEDORA-2024-abc security Moderate pkg-3.1-2.fc39.x86_64 2024-02-01 01:23:45` (its
/// header line `Name Type Severity Package Issued` is skipped). The advisory is the origin; dnf
/// does not print the installed version.
pub fn parse_dnf_line(line: &str) -> Option<SecurityUpdate> {
    let mut cols = line.split_whitespace();
    let advisory = cols.next()?;
    if advisory == "Name" || !advisory.contains('-') {
        return None;
    }
    let (package, available) = cols.find_map(split_nevra)?;
    Some(SecurityUpdate { package: cap_text(package), installed: String::new(), available: cap_text(available), origin: cap_text(advisory) })
}

pub fn parse_dnf_security(out: &str) -> (Vec<SecurityUpdate>, bool) {
    capped(out.lines().filter_map(parse_dnf_line))
}

#[cfg(test)]
mod tests {
    use super::*;

    const APT: &str = "NOTE: This is only a simulation!\n\
Reading package lists...\n\
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Inst tzdata [2024a-3ubuntu1] (2024b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all])\n\
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64]) []\n\
Inst linux-image-6.8.0-50-generic (6.8.0-50.51 Ubuntu:24.04/noble-security [amd64])\n\
Conf openssl (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Inst broken-line\n";

    #[test]
    fn apt_security_lines_only() {
        let (list, truncated) = parse_apt_security(APT);
        assert!(!truncated);
        assert_eq!(list.len(), 3, "{list:?}");
        assert_eq!(
            list[0],
            SecurityUpdate {
                package: "openssl".into(),
                installed: "3.0.13-0ubuntu3.4".into(),
                available: "3.0.13-0ubuntu3.5".into(),
                origin: "Ubuntu:24.04/noble-security".into()
            }
        );
        assert_eq!(list[1].origin, "Debian-Security:12/stable-security");
        assert_eq!((list[2].package.as_str(), list[2].installed.as_str()), ("linux-image-6.8.0-50-generic", ""), "a new package has no installed version");
        assert!(list.iter().all(|u| u.package != "tzdata"), "an update from -updates only is not a security update");
    }

    #[test]
    fn dnf_4_and_5_listings() {
        let dnf4 = "RHSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-25.el9_3.x86_64\nRHSA-2024:2000 Moderate/Sec.  kernel-5.14.0-362.24.1.el9_3.x86_64\nLast metadata expiration check: 0:10:00 ago\n";
        let (list, _) = parse_dnf_security(dnf4);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].package.as_str(), list[0].available.as_str(), list[0].origin.as_str()), ("openssl-libs", "1:3.0.7-25.el9_3", "RHSA-2024:1234"));
        assert_eq!(list[1].package, "kernel");
        let dnf5 = "Name                     Type     Severity Package                             Issued\nFEDORA-2024-abc123 security Moderate curl-8.6.0-7.fc40.x86_64 2024-02-01 01:23:45\n";
        let (list, _) = parse_dnf_security(dnf5);
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].package.as_str(), list[0].available.as_str()), ("curl", "8.6.0-7.fc40"));
        assert_eq!(split_nevra("noarch"), None);
        assert_eq!(split_nevra("foo-1.0.weird"), None);
    }

    #[test]
    fn hostile_input_is_capped_and_never_panics() {
        let many: String = (0..1500).map(|i| format!("Inst p{i} [1] (2 Debian-Security:12/stable-security [amd64])\n")).collect();
        let (list, truncated) = parse_apt_security(&many);
        assert_eq!((list.len(), truncated), (MAX_SECURITY_UPDATES, true));
        let long = format!("Inst {} [1] (2 x-security [all])", "a".repeat(10_000));
        assert_eq!(parse_apt_inst(&long).unwrap().package.chars().count(), crate::protocol::MAX_TEXT);
        for junk in ["Inst ", "Inst x )(", "Inst x [1] (", "Inst x [ (2 a-security)", "Inst ü (ü ü-security)", "RHSA x-y", "- - -.x86_64"] {
            let _ = parse_apt_inst(junk);
            let _ = parse_dnf_line(junk);
        }
    }
}
