// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Public-server check facts on recorded output (Debian 12, Ubuntu 24.04 cloud image, Rocky 9).

use super::*;
use crate::collect::status::parse_systemctl_show;
use serde_json::json;

// `sshd -T` of a hardened Debian 12 server (excerpt, the real output has ~120 lines)
const SSHD_T_HARDENED: &str = "port 22\nport 2222\naddressfamily any\nlistenaddress 0.0.0.0:22\nusepam yes\npermitrootlogin without-password\npubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\n";
const SSHD_T_OPEN: &str = "port 22\npermitrootlogin yes\npubkeyauthentication yes\npasswordauthentication yes\n";

#[test]
fn effective_sshd_settings() {
    let s = parse_sshd_t(SSHD_T_HARDENED).unwrap();
    assert_eq!(s.source, "sshd_t");
    assert_eq!(s.password_authentication, Some(false));
    assert_eq!(s.permit_root_login.as_deref(), Some("prohibit-password"), "without-password is the old name");
    assert_eq!(s.pubkey_authentication, Some(true));
    assert_eq!(s.ports, vec![22, 2222]);
    let open = parse_sshd_t(SSHD_T_OPEN).unwrap();
    assert_eq!((open.password_authentication, open.permit_root_login.as_deref()), (Some(true), Some("yes")));
    // an error message is not sshd -T output; a value outside the fixed words is unknown
    assert_eq!(parse_sshd_t("Missing privilege separation directory: /run/sshd\n"), None);
    let odd = parse_sshd_t("pubkeyauthentication yes\npasswordauthentication yes\npermitrootlogin maybe;rm\n").unwrap();
    assert_eq!(odd.permit_root_login, None);
}

// Ubuntu 24.04 cloud image: the include comes first, so its value wins over the main file
const UBUNTU_MAIN: &str = "# This is the sshd server system-wide configuration file.\nInclude /etc/ssh/sshd_config.d/*.conf\n\n#PermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\nPasswordAuthentication no\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n\nMatch User backup\n    PasswordAuthentication yes\n    PermitRootLogin yes\n";
const CLOUD_INIT: &str = "PasswordAuthentication yes\n";

#[test]
fn sshd_config_files_when_sshd_t_cannot_run() {
    let include = |pattern: &str| if pattern == "/etc/ssh/sshd_config.d/*.conf" { vec![CLOUD_INIT.to_string()] } else { Vec::new() };
    let s = parse_sshd_config(UBUNTU_MAIN, &include);
    assert_eq!(s.source, "files");
    assert_eq!(s.password_authentication, Some(true), "first value wins: the cloud-init include");
    assert_eq!(s.permit_root_login.as_deref(), Some("prohibit-password"), "commented out: the OpenSSH default; Match blocks ignored");
    assert_eq!((s.pubkey_authentication, s.ports.clone()), (Some(true), vec![22]));

    let none = |_: &str| Vec::new();
    assert_eq!(parse_sshd_config(UBUNTU_MAIN, &none).password_authentication, Some(false));
    let s = parse_sshd_config("permitrootlogin=YES\nPubkeyAuthentication   no\nPort 2200\n", &none);
    assert_eq!((s.permit_root_login.as_deref(), s.pubkey_authentication, s.ports), (Some("yes"), Some(false), vec![2200]));
    // an include loop stops at the depth cap
    let looping = |_: &str| vec!["Include again\nPasswordAuthentication no\n".to_string()];
    assert_eq!(parse_sshd_config("Include x\n", &looping).password_authentication, Some(false));
}

// `systemctl show -p Id,LoadState,ActiveState` of `UNITS`
const UNITS_DEBIAN: &str = "Id=fail2ban.service\nLoadState=loaded\nActiveState=active\n\nId=crowdsec.service\nLoadState=not-found\nActiveState=inactive\n\nId=dnf-automatic.timer\nLoadState=not-found\nActiveState=inactive\n";
const UNITS_ROCKY: &str = "Id=fail2ban.service\nLoadState=loaded\nActiveState=failed\n\nId=crowdsec.service\nLoadState=not-found\nActiveState=inactive\n\nId=dnf-automatic.timer\nLoadState=loaded\nActiveState=active\n\nId=dnf-automatic-install.timer\nLoadState=loaded\nActiveState=inactive\n";

#[test]
fn ban_services_and_dnf_automatic() {
    let debian = parse_systemctl_show(UNITS_DEBIAN);
    assert_eq!(ban_units(Some(&debian)), (Some(true), Some(false)));
    let rocky = parse_systemctl_show(UNITS_ROCKY);
    assert_eq!(ban_units(Some(&rocky)), (Some(false), Some(false)), "a failed fail2ban protects nothing");
    assert_eq!(ban_units(None), (None, None));

    let conf = "[commands]\nupgrade_type = security\n# apply_updates = yes\napply_updates = no\n";
    assert_eq!(parse_dnf_apply_updates(conf), Some(false));
    assert_eq!(parse_dnf_apply_updates("apply_updates=yes\n"), Some(true));
    assert_eq!(parse_dnf_apply_updates("[emitters]\n"), None);
    // dnf-automatic.timer only downloads unless apply_updates = yes
    assert_eq!(rpm_auto_updates(Some(&rocky), Some(false)), Some(false));
    assert_eq!(rpm_auto_updates(Some(&rocky), Some(true)), Some(true));
    assert_eq!(rpm_auto_updates(None, Some(true)), None);
}

/// The JSON the server's `server_checks::facts_from_json` reads (part B's shape, same names).
#[test]
fn the_facts_travel_in_the_network_message_with_the_server_field_names() {
    let facts = ServerChecks {
        family: "deb".into(),
        firewall: "ufw".into(),
        sshd: parse_sshd_t(SSHD_T_OPEN).unwrap(),
        fail2ban_active: Some(false),
        crowdsec_active: Some(false),
        auto_updates: Some(true),
    };
    let msg = crate::protocol::Network { server_checks: Some(facts.clone()), ..Default::default() };
    let sent = serde_json::to_value(&msg).unwrap();
    assert_eq!(
        sent["server_checks"],
        json!({ "family": "deb", "firewall": "ufw", "fail2ban_active": false, "crowdsec_active": false, "auto_updates": true,
            "sshd": { "source": "sshd_t", "password_authentication": true, "permit_root_login": "yes", "pubkey_authentication": true, "ports": [22] } })
    );
    let back: crate::protocol::Network = serde_json::from_value(sent).unwrap();
    assert_eq!(back.server_checks, Some(facts));
    // off Linux (and in an older agent's message) the field is left out
    assert!(serde_json::to_value(crate::protocol::Network::default()).unwrap().get("server_checks").is_none());
    let here = collect();
    assert_eq!(here.is_some(), cfg!(target_os = "linux"));
    if let Some(c) = here {
        assert!(["", "deb", "rpm", "apk"].contains(&c.family.as_str()));
        assert!(["", "sshd_t", "files"].contains(&c.sshd.source.as_str()));
    }
}
