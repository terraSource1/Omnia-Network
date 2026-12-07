// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The parsers on what real servers print (`tests/fixtures/host_inventory/`: Debian 12, Ubuntu
//! 22.04 / 24.04, AlmaLinux / Rocky 9, Alpine 3.20) and on hostile input.

use super::*;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/host_inventory/", $name))
    };
}

fn pkg<'a>(list: &'a Listing<Package>, name: &str) -> Option<&'a str> {
    list.items.iter().find(|p| p.name == name).map(|p| p.version.as_str())
}

#[test]
fn os_release_of_every_distribution() {
    let cases = [
        (fixture!("os_release_debian12.txt"), "debian", "12", "Debian GNU/Linux 12 (bookworm)"),
        (fixture!("os_release_ubuntu2204.txt"), "ubuntu", "22.04", "Ubuntu 22.04.4 LTS"),
        (fixture!("os_release_ubuntu2404.txt"), "ubuntu", "24.04", "Ubuntu 24.04.1 LTS"),
        (fixture!("os_release_almalinux9.txt"), "almalinux", "9.4", "AlmaLinux 9.4 (Seafoam Ocelot)"),
        (fixture!("os_release_rocky9.txt"), "rocky", "9.4", "Rocky Linux 9.4 (Blue Onyx)"),
        (fixture!("os_release_alpine320.txt"), "alpine", "3.20.3", "Alpine Linux v3.20"),
    ];
    for (text, id, version, name) in cases {
        assert_eq!(os_release(text), OsRelease { id: id.into(), version_id: version.into(), name: name.into() });
    }
    // NAME when there is no PRETTY_NAME; escapes and single quotes; garbage ignored
    let odd = "NAME='My \\\"OS\\\"'\nID=\"Custom\"\nnot a pair\nVERSION_ID=\u{1b}[31m1\n";
    assert_eq!(os_release(odd), OsRelease { id: "custom".into(), version_id: String::new(), name: "My \"OS\"".into() });
    assert_eq!(os_release(""), OsRelease::default());
}

#[test]
fn dpkg_listings_keep_only_installed_packages() {
    let debian = packages(fixture!("dpkg_debian12.txt"), "dpkg", 3000);
    assert_eq!(debian.items.len(), 18, "rc and un rows are not installed");
    assert_eq!((debian.truncated, debian.skipped), (false, 0));
    assert_eq!(pkg(&debian, "openssh-server"), Some("1:9.2p1-2+deb12u3"));
    assert_eq!(pkg(&debian, "samba"), Some("2:4.17.12+dfsg-0+deb12u1"), "held packages are installed");
    assert_eq!(pkg(&debian, "exim4-base"), None);
    assert_eq!(pkg(&debian, "telnetd"), None);
    assert!(debian.items.iter().all(|p| p.kind == "dpkg"));
    let jammy = packages(fixture!("dpkg_ubuntu2204.txt"), "dpkg", 3000);
    assert_eq!((jammy.items.len(), jammy.skipped), (15, 0));
    assert_eq!(pkg(&jammy, "redis-server"), Some("5:6.0.16-1ubuntu1"));
    let noble = packages(fixture!("dpkg_ubuntu2404.txt"), "dpkg", 3000);
    assert_eq!(pkg(&noble, "xz-utils"), Some("5.6.1+really5.4.5-1build0.1"));
}

#[test]
fn rpm_and_apk_listings() {
    let alma = packages(fixture!("rpm_almalinux9.txt"), "rpm", 3000);
    assert_eq!((alma.items.len(), alma.skipped), (7, 0), "gpg-pubkey is not a package");
    assert_eq!(pkg(&alma, "openssl-libs"), Some("1:3.0.7-27.el9"));
    assert_eq!(pkg(&alma, "httpd"), Some("2.4.57-11.el9_4.1"), "the zero epoch is dropped");
    let rocky = packages(fixture!("rpm_rocky9.txt"), "rpm", 3000);
    assert_eq!(pkg(&rocky, "nginx"), Some("1:1.20.1-14.el9_2.1"));
    assert_eq!(pkg(&rocky, "gpg-pubkey"), None);
    let alpine = packages(fixture!("apk_alpine320.txt"), "apk", 3000);
    assert_eq!((alpine.items.len(), alpine.skipped), (16, 1), "the warning line is skipped");
    assert_eq!(pkg(&alpine, "alpine-baselayout-data"), Some("3.6.5-r0"));
    assert_eq!(pkg(&alpine, "openssh-server"), Some("9.7_p1-r4"));
    assert_eq!(pkg(&alpine, "py3-setuptools"), Some("70.3.0-r0"));
    assert_eq!(pkg(&alpine, "ca-certificates-bundle"), Some("20240705-r0"));
    assert_eq!(packages("bash\t5.1", "msi", 10), Listing::default(), "unknown kind");
}

#[test]
fn caps_cut_and_say_so() {
    let alma = packages(fixture!("rpm_almalinux9.txt"), "rpm", 3);
    assert_eq!((alma.items.len(), alma.truncated), (3, true));
    let exact = packages(fixture!("rpm_almalinux9.txt"), "rpm", 7);
    assert_eq!((exact.items.len(), exact.truncated), (7, false));
    assert!(listening(fixture!("ss_listen.txt"), 0).truncated);
}

#[test]
fn ss_listening_ports() {
    let ports = listening(fixture!("ss_listen.txt"), 500);
    assert_eq!((ports.items.len(), ports.skipped), (12, 0));
    let at = |i: usize| &ports.items[i];
    assert_eq!(*at(0), ListeningPort { proto: "udp".into(), addr: "127.0.0.54".into(), port: 53, process: Some("systemd-resolve".into()), pid: Some(612) });
    assert_eq!(at(1).addr, "127.0.0.53%lo");
    assert_eq!((at(2).port, at(2).process.as_deref(), at(2).pid), (161, None, None), "another user's socket: not visible, never invented");
    assert_eq!((at(3).proto.as_str(), at(3).addr.as_str()), ("udp6", "::"));
    assert_eq!(*at(5), ListeningPort { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 80, process: Some("nginx".into()), pid: Some(1210) });
    assert_eq!((at(7).proto.as_str(), at(7).addr.as_str(), at(7).port), ("tcp6", "::", 22));
    assert_eq!((at(9).proto.as_str(), at(9).addr.as_str(), at(9).port), ("tcp6", "*", 9100));
    assert_eq!(at(10).addr, "fe80::1%eth0");
    assert_eq!((at(11).addr.as_str(), at(11).pid), ("::ffff:192.168.10.5", Some(2001)));
}

#[test]
fn ss_established_connections() {
    let conns = established(fixture!("ss_established.txt"), 2000);
    assert_eq!((conns.items.len(), conns.skipped), (6, 0));
    assert_eq!(
        conns.items[0],
        Connection {
            proto: "tcp".into(),
            local_addr: "192.168.10.5".into(),
            local_port: 22,
            remote_addr: "192.168.10.50".into(),
            remote_port: 51234,
            state: "ESTAB".into(),
            process: Some("sshd".into()),
            pid: Some(3100),
        }
    );
    assert_eq!((conns.items[2].process.as_deref(), conns.items[2].pid), (None, None));
    let v6 = &conns.items[4];
    assert_eq!((v6.proto.as_str(), v6.local_addr.as_str(), v6.remote_addr.as_str(), v6.remote_port), ("tcp6", "2001:db8::5", "2001:db8::99", 50110));
    // with netid and state columns (no state filter)
    let full = established("tcp   ESTAB  0      0      10.0.0.1:22   10.0.0.2:40000 users:((\"sshd\",pid=7,fd=3))", 10);
    assert_eq!((full.items[0].state.as_str(), full.items[0].pid), ("ESTAB", Some(7)));
}

#[test]
fn apt_counts_only_security_pockets() {
    let debian = apt_security_updates(fixture!("apt_upgrade_debian12.txt"), 1000);
    let names: Vec<&str> = debian.items.iter().map(|u| u.package.as_str()).collect();
    assert_eq!(names, ["libssl3", "openssh-server", "openssl"], "base-files and tzdata are not security updates");
    assert_eq!(debian.skipped, 0);
    assert_eq!(
        debian.items[1],
        SecurityUpdate {
            package: "openssh-server".into(),
            installed: "1:9.2p1-2+deb12u3".into(),
            available: "1:9.2p1-2+deb12u4".into(),
            origin: "Debian-Security:12/stable-security".into(),
        }
    );
    let jammy = apt_security_updates(fixture!("apt_upgrade_ubuntu2204.txt"), 1000);
    let names: Vec<&str> = jammy.items.iter().map(|u| u.package.as_str()).collect();
    assert_eq!(names, ["libssl3", "openssl", "vim-common"]);
    assert_eq!(jammy.items[0].origin, "Ubuntu:22.04/jammy-security");
    let noble = apt_security_updates(fixture!("apt_upgrade_ubuntu2404.txt"), 1000);
    assert_eq!(noble.items.len(), 2, "python3.12 comes from noble-updates only");
    assert_eq!(noble.items[0].origin, "Ubuntu:24.04/noble-security");
    // a lookalike suite is not a security pocket; a new package is not an update
    let odd = "Inst evil [1] (2 Evil:1/noble-securityx [amd64])\nInst newpkg (1.0 Ubuntu:24.04/noble-security [amd64])\nInst broken [1.0 (oops\n";
    let odd = apt_security_updates(odd, 10);
    assert_eq!((odd.items.len(), odd.skipped), (0, 1));
}

#[test]
fn dnf_yum_and_apk_updates() {
    let alma = dnf_security_updates(fixture!("dnf_updateinfo_almalinux9.txt"), 1000);
    assert_eq!((alma.items.len(), alma.skipped), (5, 0));
    assert_eq!(
        alma.items[1],
        SecurityUpdate { package: "openssl-libs".into(), installed: String::new(), available: "1:3.0.7-28.el9_4".into(), origin: "ALSA-2024:6356 Important".into() }
    );
    assert_eq!(alma.items[3].available, "8.7p1-43.el9.alma.1");
    let rocky = dnf_security_updates(fixture!("yum_updateinfo_rocky9.txt"), 1000);
    assert_eq!(rocky.items.len(), 5);
    assert_eq!((rocky.items[4].package.as_str(), rocky.items[4].origin.as_str()), ("libcurl", "RLSA-2024:4766 Low"));
    let dnf5 = dnf_security_updates("Name Type Severity Package Issued\nFEDORA-2024-1a2b security Moderate curl-8.6.0-10.fc40.x86_64 2024-10-01 10:00:00\n", 10);
    assert_eq!((dnf5.items[0].package.as_str(), dnf5.items[0].origin.as_str()), ("curl", "FEDORA-2024-1a2b Moderate"));
    // the installed version comes from the package listing
    let listed = packages(fixture!("rpm_almalinux9.txt"), "rpm", 3000);
    let filled = with_installed(alma.items, &listed.items);
    assert_eq!(filled[1].installed, "1:3.0.7-27.el9");
    assert_eq!(filled[0].installed, "", "openssl itself is not in the listing");
    let alpine = apk_updates(fixture!("apk_version_alpine320.txt"), 1000);
    assert_eq!((alpine.items.len(), alpine.skipped), (5, 0));
    assert_eq!(
        alpine.items[2],
        SecurityUpdate { package: "libcrypto3".into(), installed: "3.3.2-r0".into(), available: "3.3.2-r1".into(), origin: ALPINE_ANY_UPDATE.into() }
    );
}

#[test]
fn hostile_input_is_skipped_never_a_panic() {
    let long = format!("{}\t1.0\n", "a".repeat(MAX_LINE_CHARS + 1));
    let escape = "nginx\u{1b}[31m\t1.0\nok\t1.0\n";
    let wide = format!("{}\t1.0\n", "é".repeat(30));
    for text in [long.as_str(), escape, wide.as_str(), "\t\t\t\n", "only-a-name\n"] {
        let list = packages(text, "dpkg", 10);
        assert!(list.items.iter().all(|p| p.name.len() <= MAX_FIELD_CHARS && !p.name.chars().any(char::is_control)));
    }
    assert_eq!(packages(escape, "dpkg", 10).items.len(), 1);
    assert_eq!(packages(&long, "dpkg", 10).skipped, 1);
    let garbage = ["", "\0\0\0", "tcp", "tcp LISTEN", "tcp LISTEN 0 0 nocolon x", "tcp LISTEN 0 0 1.2.3.4:99999 *:*", "x y z 1 2 3", "0 0 [::]:22", "Inst", "Inst [", "A B/Sec. c"];
    for text in garbage {
        let _ = os_release(text);
        assert!(listening(text, 10).items.is_empty(), "{text:?}");
        assert!(established(text, 10).items.is_empty(), "{text:?}");
        assert!(apt_security_updates(text, 10).items.is_empty());
        assert!(dnf_security_updates(text, 10).items.is_empty());
        assert!(apk_updates(text, 10).items.is_empty());
        for kind in ["dpkg", "rpm", "apk"] {
            let _ = packages(text, kind, 10);
        }
    }
    // a cut process field: the port is kept, the process is not invented
    let cut = listening("0 0 [::]:22 *:* users:((\"", 10);
    assert_eq!((cut.items[0].port, cut.items[0].process.as_deref()), (22, None));
    // an injected process name is cleaned text, nothing more
    let sneaky = "tcp LISTEN 0 0 0.0.0.0:22 0.0.0.0:* users:((\"<img src=x onerror=alert(1)>\",pid=5,fd=3))";
    let ports = listening(sneaky, 10);
    assert_eq!(ports.items[0].process.as_deref(), Some("<img src=x onerror=alert(1)>"));
}
