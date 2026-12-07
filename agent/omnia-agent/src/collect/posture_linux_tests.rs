// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Linux posture parsers on sample output in the format each tool prints.

use super::*;

#[test]
fn ufw_and_firewalld() {
    assert_eq!(parse_ufw("Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n"), Some(true));
    assert_eq!(parse_ufw("Status: inactive\n"), Some(false));
    assert_eq!(parse_ufw("ERROR: You need to be root to run this script\n"), None);
    assert_eq!(parse_firewalld("running\n"), Some(true));
    assert_eq!(parse_firewalld("not running\n"), Some(false));
    assert_eq!(parse_firewalld(""), None);
}

const NFT_FILTERING: &str = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established,related accept\n\t\tiif \"lo\" accept\n\t\ttcp dport 22 accept\n\t\tcounter packets 0 bytes 0 drop\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n}\n";
const NFT_POLICY_DROP: &str = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n";
const NFT_DOCKER_ONLY: &str = "table ip nat {\n\tchain DOCKER {\n\t\tiifname \"docker0\" counter packets 0 bytes 0 return\n\t}\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\ntable ip filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tcounter packets 0 bytes 0 jump DOCKER-USER\n\t}\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n";

#[test]
fn nftables_input_filtering() {
    assert_eq!(parse_nft(NFT_FILTERING), Some(true));
    assert_eq!(parse_nft(NFT_POLICY_DROP), Some(true));
    // Docker's forward rules are not a host firewall
    assert_eq!(parse_nft(NFT_DOCKER_ONLY), Some(false));
    assert_eq!(parse_nft(""), Some(false));
}

#[test]
fn iptables_and_the_combined_verdict() {
    assert_eq!(parse_iptables("-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n"), Some(true));
    assert_eq!(parse_iptables("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j REJECT --reject-with icmp-port-unreachable\n"), Some(true));
    assert_eq!(parse_iptables("-P INPUT ACCEPT\n"), Some(false));
    assert_eq!(parse_iptables(""), None);
    let on = firewall(&[("ufw", Some(false)), ("firewalld", None), ("nftables", Some(true)), ("iptables", None)]);
    assert_eq!((on.state.as_str(), on.value.as_str()), ("ok", Some("nftables")));
    assert_eq!(firewall(&[("ufw", Some(false)), ("nftables", Some(false))]).state, "critical");
    assert_eq!(firewall(&[("ufw", None), ("nftables", None)]).state, "unknown");
}

// `lsblk -J -o NAME,TYPE,MOUNTPOINT`: LUKS + LVM laptop, plain Raspberry Pi SD card, container
const LSBLK_LUKS: &str = r#"{
   "blockdevices": [
      {"name":"nvme0n1", "type":"disk", "mountpoint":null,
         "children": [
            {"name":"nvme0n1p1", "type":"part", "mountpoint":"/boot/efi"},
            {"name":"nvme0n1p2", "type":"part", "mountpoint":"/boot"},
            {"name":"nvme0n1p3", "type":"part", "mountpoint":null,
               "children": [
                  {"name":"nvme0n1p3_crypt", "type":"crypt", "mountpoint":null,
                     "children": [
                        {"name":"vgubuntu-root", "type":"lvm", "mountpoint":"/"},
                        {"name":"vgubuntu-swap_1", "type":"lvm", "mountpoint":"[SWAP]"}
                     ]
                  }
               ]
            }
         ]
      }
   ]
}"#;
const LSBLK_PI: &str = r#"{"blockdevices":[{"name":"mmcblk0","type":"disk","mountpoint":null,"children":[{"name":"mmcblk0p1","type":"part","mountpoint":"/boot/firmware"},{"name":"mmcblk0p2","type":"part","mountpoint":"/"}]}]}"#;
const LSBLK_NEW: &str = r#"{"blockdevices":[{"name":"sda","type":"disk","mountpoints":[null],"children":[{"name":"luks-1","type":"crypt","mountpoints":["/home","/"]}]}]}"#;

#[test]
fn root_on_luks() {
    assert_eq!(parse_lsblk_root_encrypted(LSBLK_LUKS), Some(true));
    assert_eq!(parse_lsblk_root_encrypted(LSBLK_PI), Some(false));
    assert_eq!(parse_lsblk_root_encrypted(LSBLK_NEW), Some(true));
    assert_eq!(parse_lsblk_root_encrypted(r#"{"blockdevices":[{"name":"loop0","type":"loop","mountpoint":"/snap/core/1"}]}"#), None);
    assert_eq!(parse_lsblk_root_encrypted("lsblk: unknown column"), None);
    assert_eq!(disk_encryption(Some(false)).state, "warning");
}

const APT_SIM: &str = "NOTE: This is only a simulation!\n      apt-get needs root privileges for real execution.\nReading package lists...\nBuilding dependency tree...\nCalculating upgrade...\nThe following packages will be upgraded:\n  libssl3 openssl tzdata\n3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst libssl3 [3.0.11-1~deb12u1] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst openssl [3.0.11-1~deb12u1] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])\nInst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.8/stable [all])\nConf libssl3 (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])\nConf openssl (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])\nConf tzdata (2024b-0+deb12u1 Debian:12.8/stable [all])\n";
const DNF_LIST: &str = "\nkernel.x86_64                 5.14.0-427.22.1.el9_4        baseos\nopenssl-libs.x86_64           1:3.0.7-27.el9               baseos\npython3-requests.noarch       2.25.1-9.el9                 appstream\nObsoleting Packages\ngrub2-tools.x86_64            1:2.06-82.el9                baseos\n    grub2-tools.x86_64        1:2.06-80.el9                @baseos\n";

#[test]
fn pending_updates() {
    assert_eq!(parse_apt_simulate(APT_SIM), 3);
    assert_eq!(parse_apt_simulate("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"), 0);
    assert_eq!(parse_dnf_check_update(DNF_LIST, Some(100)), Some(3));
    assert_eq!(parse_dnf_check_update("", Some(0)), Some(0));
    assert_eq!(parse_dnf_check_update("Error: Failed to download metadata for repo 'baseos'\n", Some(1)), None);
}

#[test]
fn unattended_upgrades_configuration() {
    let on = "// generated\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
    assert_eq!(parse_apt_periodic(on), Some(true));
    assert_eq!(parse_apt_periodic(&format!("{on}\nAPT::Periodic::Unattended-Upgrade \"0\";\n")), Some(false));
    assert_eq!(parse_apt_periodic("// APT::Periodic::Unattended-Upgrade \"1\";\n"), None);
    assert_eq!(parse_apt_periodic(""), None);
}

// `journalctl -o cat SYSLOG_FACILITY=4 SYSLOG_FACILITY=10`
const JOURNAL: &str = "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root\nFailed password for root from 203.0.113.9 port 50122 ssh2\nInvalid user admin from 203.0.113.9 port 50130\nFailed password for invalid user admin from 203.0.113.9 port 50130 ssh2\nAccepted publickey for alice from 198.51.100.20 port 51000 ssh2: ED25519 SHA256:abc\npam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/1 ruser=alice rhost=  user=alice\nFAILED LOGIN (1) on '/dev/tty2' FOR 'pi', Authentication failure\npam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)\n";

#[test]
fn failed_logins_from_the_journal() {
    assert_eq!(count_failed_logins(JOURNAL), 4);
    assert_eq!(count_failed_logins(""), 0);
}

#[test]
fn failed_logins_from_auth_log_of_the_last_day() {
    let now = parse_rfc3339("2026-11-08T12:00:00+01:00").unwrap();
    assert_eq!(Some(now), parse_rfc3339("2026-11-08T11:00:00Z"));
    assert_eq!(parse_rfc3339("2026-11-08T11:00:00.5-02:30"), Some(now + 2.0 * 3600.0 + 1800.0 + 0.5));
    let log = "2026-11-06T09:00:00.000000+01:00 host sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n\
               2026-11-07T13:00:00.123456+01:00 host sshd[2]: Failed password for root from 203.0.113.9 port 2 ssh2\n\
               2026-11-08T11:59:00.000000+01:00 host sshd[3]: Failed password for invalid user x from 203.0.113.9 port 3 ssh2\n\
               2026-11-08T11:59:30.000000+01:00 host sshd[3]: Accepted password for pi from 192.168.1.2 port 4 ssh2\n";
    assert_eq!(count_authlog_24h(log, now), Some(2));
    assert_eq!(count_authlog_24h("Nov  8 11:59:00 host sshd[3]: Failed password for root\n", now), None);
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0.0));
    assert_eq!(parse_rfc3339("2000-03-01T00:00:00Z"), Some(951_868_800.0));
    assert_eq!(parse_rfc3339("garbage"), None);
}

#[test]
fn clamav() {
    let none = antivirus(&Clam::default());
    assert_eq!((none[0].state.as_str(), none[1].state.as_str()), ("warning", "unknown"));
    let clam = Clam { installed: true, running: Some(true), on_access: Some(false), signature_age_days: Some(0.5) };
    let c = antivirus(&clam);
    assert_eq!(c.iter().map(|c| c.state.as_str()).collect::<Vec<_>>(), vec!["ok", "ok", "warning", "ok"]);
    assert_eq!(c[0].value, "ClamAV");
}
