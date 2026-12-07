// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Tests of `server_checks.rs` with recorded command outputs.

use super::*;

/// `sshd -T` as root on Debian 12 (cut).
const SSHD_T: &str = "port 22\nport 2222\naddressfamily any\nlistenaddress 0.0.0.0:22\npermitrootlogin without-password\npubkeyauthentication yes\n\
passwordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n";

/// A user without root on Ubuntu 24.04: `sshd -T` refused, the files read instead. cloud-init's
/// drop-in turns passwords on; the second drop-in comes too late to change it.
const UBUNTU_FILES: &str = "#omnia-main\n# This is the sshd server system-wide configuration file.\n\nInclude /etc/ssh/sshd_config.d/*.conf\n\n\
#PermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\nUsePAM yes\nPasswordAuthentication no\n\
Match User anoncvs\n\tPermitRootLogin yes\n#omnia-dropin\nPasswordAuthentication yes\n#omnia-dropin\nPasswordAuthentication no\nPermitRootLogin yes\n";

/// RHEL 9: `/etc/ssh/sshd_config` is mode 600.
const RHEL_UNREADABLE: &str = "#omnia-main\n#omnia-unreadable\n";

/// `Command::Services` on a Debian server with nothing installed.
const DEBIAN_BARE: &str = "unit fail2ban.service inactive \nunit crowdsec.service inactive \nunit unattended-upgrades.service inactive \n\
unit apt-daily-upgrade.timer active enabled\nunit dnf-automatic.timer inactive \nunit dnf-automatic-install.timer inactive \nunit dnf5-automatic.timer inactive \n";

/// `Command::Services` on a hardened Ubuntu server.
const UBUNTU_GOOD: &str = "unit fail2ban.service active enabled\nunit crowdsec.service inactive \nunit unattended-upgrades.service active enabled\n\
unit apt-daily-upgrade.timer active enabled\nunit dnf-automatic.timer inactive \nunit dnf-automatic-install.timer inactive \nunit dnf5-automatic.timer inactive \n\
APT::Periodic::Unattended-Upgrade \"1\";\ntool ufw\n";

/// `Command::Services` on Rocky 9 with dnf-automatic only downloading.
const ROCKY_DOWNLOAD_ONLY: &str = "unit fail2ban.service inactive \nunit crowdsec.service active enabled\nunit unattended-upgrades.service inactive \n\
unit apt-daily-upgrade.timer inactive \nunit dnf-automatic.timer active enabled\nunit dnf-automatic-install.timer inactive \nunit dnf5-automatic.timer inactive \n\
apply_updates = no\ntool firewall-cmd\n";

/// `ss -H -tulpn` read as a user (cut to the ports that matter).
fn ports() -> Vec<ListeningPort> {
    let p = |proto: &str, addr: &str, port: u16, process: Option<&str>| ListeningPort { proto: proto.into(), addr: addr.into(), port, process: process.map(Into::into), pid: None };
    vec![
        p("tcp", "0.0.0.0", 22, Some("sshd")),
        p("tcp6", "::", 22, Some("sshd")),
        p("tcp", "0.0.0.0", 443, Some("caddy")),
        p("udp", "*", 443, Some("caddy")),
        p("udp", "0.0.0.0", 51820, None),
        p("udp", "10.0.0.5%eth0", 68, Some("systemd-network")),
        p("tcp", "127.0.0.1", 5432, None),
        p("tcp", "127.0.0.53%lo", 53, None),
        p("tcp", "10.66.0.2", 9100, Some("node_exporter")),
        p("tcp", "0.0.0.0", 3306, Some("mysqld")),
        p("tcp6", "::", 3306, Some("mysqld")),
        p("tcp", "203.0.113.7", 8080, Some("java\u{1b}[31m")),
        p("udp", "0.0.0.0", 123, Some("ntpd")),
    ]
}

#[test]
fn sshd_t_is_the_effective_configuration() {
    let facts = parse_sshd(SSHD_T);
    assert_eq!(facts.source, SSHD_EFFECTIVE);
    assert_eq!(facts.password_authentication, Some(false));
    assert_eq!(facts.permit_root_login.as_deref(), Some("prohibit-password"));
    assert_eq!(facts.pubkey_authentication, Some(true));
    assert_eq!(facts.ports, vec![22, 2222]);
}

#[test]
fn files_are_read_like_sshd_does() {
    let facts = parse_sshd(UBUNTU_FILES);
    assert_eq!(facts.source, SSHD_FILES);
    // the first drop-in comes before the main file's line, a Match block never counts
    assert_eq!(facts.password_authentication, Some(true));
    assert_eq!(facts.permit_root_login.as_deref(), Some("yes"), "set by the second drop-in");
    assert_eq!(facts.pubkey_authentication, Some(true), "OpenSSH default");
    assert_eq!(facts.ports, vec![22]);
    // without an Include line the drop-ins are not read; nothing set: the defaults
    let facts = parse_sshd("#omnia-main\nPermitRootLogin=no\n#omnia-dropin\nPermitRootLogin yes\n");
    assert_eq!(facts.permit_root_login.as_deref(), Some("no"));
    assert_eq!(facts.password_authentication, Some(true));
}

#[test]
fn an_unreadable_or_empty_configuration_is_not_checked() {
    for text in [RHEL_UNREADABLE, "", "sshd: no hostkeys available -- exiting.\n"] {
        assert_eq!(parse_sshd(text), SshdFacts::default(), "{text:?}");
    }
    let report = evaluate(&ServerFacts::default(), &[], None);
    assert!(report.to_fix.is_empty(), "never a guess: {:?}", report.to_fix);
    assert_eq!(report.not_checked, vec![NOT_CHECKED_SSHD, NOT_CHECKED_INTRUSION_BAN, NOT_CHECKED_AUTO_UPDATES]);
}

#[test]
fn services_tell_the_ban_service_the_updates_and_the_firewall() {
    let bare = facts_from_ssh("dpkg", SshdFacts::default(), &parse_services(DEBIAN_BARE));
    assert_eq!((bare.family.as_str(), bare.fail2ban_active, bare.crowdsec_active, bare.auto_updates), (FAMILY_DEB, Some(false), Some(false), Some(false)));
    assert_eq!(bare.firewall, "");
    let good = facts_from_ssh("dpkg", SshdFacts::default(), &parse_services(UBUNTU_GOOD));
    assert_eq!((good.fail2ban_active, good.auto_updates, good.firewall.as_str()), (Some(true), Some(true), FIREWALL_UFW));
    let rocky = facts_from_ssh("rpm", SshdFacts::default(), &parse_services(ROCKY_DOWNLOAD_ONLY));
    assert_eq!((rocky.crowdsec_active, rocky.auto_updates, rocky.firewall.as_str()), (Some(true), Some(false), FIREWALL_FIREWALLD));
    let installs = ROCKY_DOWNLOAD_ONLY.replace("apply_updates = no", "apply_updates = yes");
    assert_eq!(facts_from_ssh("rpm", SshdFacts::default(), &parse_services(&installs)).auto_updates, Some(true));
    // no systemd (Alpine with OpenRC): unknown, not "off"
    let alpine = facts_from_ssh("apk", SshdFacts::default(), &parse_services("#omnia-no-systemctl\n"));
    assert_eq!((alpine.fail2ban_active, alpine.crowdsec_active, alpine.auto_updates), (None, None, None));
}

#[test]
fn only_ports_reachable_from_outside_count() {
    for addr in ["0.0.0.0", "*", "::", "[::]", "203.0.113.7", "2001:db8::1", "0.0.0.0%eth0", "garbage"] {
        assert!(reachable_from_outside(addr), "{addr}");
    }
    for addr in ["127.0.0.1", "127.0.0.53%lo", "::1", "10.66.0.2", "192.168.1.4", "100.64.0.9", "169.254.1.1", "fe80::1%eth0", "fd00::5", "::ffff:127.0.0.1"] {
        assert!(!reachable_from_outside(addr), "{addr}");
    }
}

#[test]
fn a_bare_debian_server_gets_every_item_with_its_command() {
    let facts = facts_from_ssh("dpkg", parse_sshd(UBUNTU_FILES), &parse_services(DEBIAN_BARE));
    let report = evaluate(&facts, &ports(), Some(22));
    assert!(report.not_checked.is_empty());
    let got: Vec<(&str, Severity, &str)> = report.to_fix.iter().map(|f| (f.check.as_str(), f.severity, f.subject.as_str())).collect();
    assert_eq!(
        got,
        vec![
            (CHECK_SSH_PASSWORD, Severity::High, "PasswordAuthentication yes"),
            (CHECK_SSH_ROOT_LOGIN, Severity::High, "PermitRootLogin yes"),
            (CHECK_EXPOSED_PORT, Severity::High, "3306/tcp 0.0.0.0 (mysqld)"),
            (CHECK_INTRUSION_BAN, Severity::Medium, "fail2ban / CrowdSec"),
            (CHECK_AUTO_UPDATES, Severity::Medium, ""),
            (CHECK_EXPOSED_PORT, Severity::Medium, "8080/tcp 203.0.113.7 (java[31m)"),
            (CHECK_EXPOSED_PORT, Severity::Medium, "123/udp 0.0.0.0 (ntpd)"),
        ]
    );
    let fix = |check: &str| report.to_fix.iter().find(|f| f.check == check).unwrap().fix.clone();
    assert_eq!(
        fix(CHECK_SSH_PASSWORD),
        "sudo sed -i '1i PasswordAuthentication no' /etc/ssh/sshd_config && sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd 2>/dev/null || sudo rc-service sshd reload)"
    );
    assert_eq!(fix(CHECK_INTRUSION_BAN), "sudo apt-get install -y fail2ban && sudo systemctl enable --now fail2ban");
    assert!(fix(CHECK_AUTO_UPDATES).starts_with("sudo apt-get install -y unattended-upgrades && "));
    // no firewall found on a Debian server: ufw; the process name never enters a command
    assert_eq!(report.to_fix[2].fix, "sudo ufw deny 3306/tcp");
    assert!(report.to_fix.iter().all(|f| !f.fix.contains("java") && !f.fix.contains('\u{1b}')));
}

#[test]
fn a_hardened_server_has_nothing_to_fix() {
    let mut facts = facts_from_ssh("dpkg", parse_sshd(SSHD_T), &parse_services(UBUNTU_GOOD));
    facts.sshd.permit_root_login = Some("no".into());
    let quiet: Vec<ListeningPort> = ports().into_iter().filter(|p| ![3306, 8080, 123].contains(&p.port)).collect();
    assert_eq!(evaluate(&facts, &quiet, Some(22)), Report::default());
    // root with a key only: low; a custom SSH port from sshd or the host is expected
    facts.sshd.permit_root_login = Some("prohibit-password".into());
    let mut custom = quiet.clone();
    custom.push(ListeningPort { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 2222, process: None, pid: None });
    custom.push(ListeningPort { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 2200, process: None, pid: None });
    let report = evaluate(&facts, &custom, Some(2200));
    assert_eq!(report.to_fix.len(), 1);
    assert_eq!((report.to_fix[0].check.as_str(), report.to_fix[0].severity), (CHECK_SSH_ROOT_LOGIN, Severity::Low));
}

#[test]
fn port_commands_follow_the_firewall_found() {
    let one = [ListeningPort { proto: "udp6".into(), addr: "::".into(), port: 5353, process: None, pid: None }];
    let fix = |family: &str, firewall: &str| {
        let facts = ServerFacts { family: family.into(), firewall: firewall.into(), fail2ban_active: Some(true), auto_updates: Some(true), ..ServerFacts::default() };
        evaluate(&facts, &one, None).to_fix[0].fix.clone()
    };
    assert_eq!(fix(FAMILY_RPM, ""), "sudo firewall-cmd --permanent --remove-port=5353/udp && sudo firewall-cmd --reload");
    assert_eq!(fix(FAMILY_RPM, FIREWALL_UFW), "sudo ufw deny 5353/udp");
    assert_eq!(fix(FAMILY_APK, ""), "sudo iptables -A INPUT -p udp --dport 5353 -j DROP");
}

#[test]
fn facts_sent_as_json_keep_only_known_values() {
    let sent = serde_json::json!({
        "family": "deb", "firewall": "pf", "fail2ban_active": true, "crowdsec_active": null, "auto_updates": false,
        "sshd": { "source": "files", "password_authentication": true, "permit_root_login": "maybe", "pubkey_authentication": true, "ports": [22, 0, 2222] },
        "extra": "ignored"
    });
    let facts = facts_from_json(&sent).unwrap();
    assert_eq!((facts.family.as_str(), facts.firewall.as_str()), (FAMILY_DEB, ""));
    assert_eq!((facts.sshd.permit_root_login.clone(), facts.sshd.ports.clone()), (None, vec![22, 2222]));
    let unknown_source = serde_json::json!({ "sshd": { "source": "guess", "password_authentication": true } });
    assert_eq!(facts_from_json(&unknown_source).unwrap().sshd, SshdFacts::default());
    assert_eq!(facts_from_json(&serde_json::json!("text")), None);
    // the stored JSON reads back the same
    let back: ServerFacts = serde_json::from_str(&serde_json::to_string(&facts).unwrap()).unwrap();
    assert_eq!(back, facts);
    // severities are lowercase words in JSON
    assert_eq!(serde_json::to_value(Severity::High).unwrap(), serde_json::json!("high"));
}

#[tokio::test]
async fn the_port_of_a_configured_tunnel_is_expected() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    crate::host_inventory::db::ensure_schema(&pool).await.unwrap();
    let facts = ServerFacts { fail2ban_active: Some(true), auto_updates: Some(true), ..ServerFacts::default() };
    let mut conn = pool.acquire().await.unwrap();
    store_facts(&mut conn, "ssh", 1, &facts).await.unwrap();
    drop(conn);
    sqlx::query("INSERT INTO host_ports (source_kind, source_id, proto, addr, port) VALUES ('ssh', 1, 'udp', '0.0.0.0', 51999)").execute(&pool).await.unwrap();
    let checks = |v: Value| v["to_fix"].as_array().unwrap().iter().map(|f| f["check"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(checks(report_json(&pool, "ssh", 1, None).await.unwrap()), [CHECK_EXPOSED_PORT], "no tunnel table: only 51820 expected");
    sqlx::query("CREATE TABLE server_tunnels (id INTEGER PRIMARY KEY, port INTEGER NOT NULL)").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO server_tunnels (port) VALUES (51999)").execute(&pool).await.unwrap();
    assert!(checks(report_json(&pool, "ssh", 1, None).await.unwrap()).is_empty(), "the tunnel's own port");
}
