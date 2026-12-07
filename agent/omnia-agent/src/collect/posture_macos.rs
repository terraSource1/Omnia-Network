// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! macOS posture: parsers (pure, built everywhere) and the gathering (macOS only).
//! FileVault `fdesetup status`, application firewall `socketfilterfw --getglobalstate`,
//! `softwareupdate -l` (daily), automatic updates from `/Library/Preferences/com.apple.SoftwareUpdate`,
//! screen lock only when a managed profile sets it (the user setting is not readable by a system
//! service). Antivirus: Apple's built-in XProtect (its signature age from the bundle date).
//! Failed logins are not read on macOS (`log show` over 24 h is too heavy): `unknown`.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::posture::{check, unknown, State};
use crate::protocol::PostureCheck;
use serde_json::Value;

pub const XPROTECT_BUNDLE: &str = "/Library/Apple/System/Library/CoreServices/XProtect.bundle";
/// XProtect updates arrive every few weeks, not daily.
pub const XPROTECT_OK_DAYS: f64 = 45.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVault {
    On,
    Off,
    Encrypting,
    Decrypting,
}

/// `fdesetup status`.
pub fn parse_fdesetup(out: &str) -> Option<FileVault> {
    if out.contains("Encryption in progress") {
        Some(FileVault::Encrypting)
    } else if out.contains("Decryption in progress") {
        Some(FileVault::Decrypting)
    } else if out.contains("FileVault is On") {
        Some(FileVault::On)
    } else if out.contains("FileVault is Off") {
        Some(FileVault::Off)
    } else {
        None
    }
}

pub fn disk_encryption(fv: Option<FileVault>) -> PostureCheck {
    match fv {
        Some(FileVault::On) => check("disk_encryption", State::Ok, Value::Bool(true)),
        Some(FileVault::Off) => check("disk_encryption", State::Warning, Value::Bool(false)),
        Some(FileVault::Encrypting) => check("disk_encryption", State::Warning, Value::String("encrypting".into())),
        Some(FileVault::Decrypting) => check("disk_encryption", State::Warning, Value::String("decrypting".into())),
        None => unknown("disk_encryption"),
    }
}

/// `socketfilterfw --getglobalstate`: `Firewall is enabled. (State = 1)`, `... (State = 2)`
/// (block all) or `Firewall is disabled. (State = 0)`.
pub fn parse_socketfilterfw(out: &str) -> Option<bool> {
    if out.contains("State = 0") || out.contains("is disabled") {
        Some(false)
    } else if out.contains("State = 1") || out.contains("State = 2") || out.contains("is enabled") || out.contains("is blocking") {
        Some(true)
    } else {
        None
    }
}

pub fn firewall(on: Option<bool>) -> PostureCheck {
    match on {
        Some(true) => check("firewall_enabled", State::Ok, Value::Bool(true)),
        Some(false) => check("firewall_enabled", State::Critical, Value::Bool(false)),
        None => unknown("firewall_enabled"),
    }
}

/// `softwareupdate -l` (stdout and stderr together: "No new software available." goes to stderr).
pub fn parse_softwareupdate(out: &str) -> Option<u64> {
    let listed = out.lines().filter(|l| l.trim_start().starts_with("* ")).count() as u64;
    if listed > 0 {
        Some(listed)
    } else if out.contains("No new software available") {
        Some(0)
    } else {
        None
    }
}

/// `defaults read /Library/Preferences/com.apple.SoftwareUpdate` (old-style plist text). An
/// explicit `0` on automatic check or security/critical installs means "off"; keys that are not
/// set keep the macOS default (on). `None` when the output is not a dictionary.
pub fn parse_softwareupdate_prefs(text: &str) -> Option<bool> {
    if !text.trim_start().starts_with('{') {
        return None;
    }
    let off = |key: &str| {
        text.lines().any(|l| {
            let t = l.trim();
            t.strip_prefix(key).map(|r| r.trim_start()).and_then(|r| r.strip_prefix('=')).is_some_and(|v| v.trim().trim_end_matches(';').trim() == "0")
        })
    };
    Some(!(off("AutomaticCheckEnabled") || off("CriticalUpdateInstall") || off("ConfigDataInstall")))
}

pub fn auto_updates(on: Option<bool>) -> PostureCheck {
    match on {
        Some(true) => check("auto_updates", State::Ok, Value::Bool(true)),
        Some(false) => check("auto_updates", State::Warning, Value::Bool(false)),
        None => unknown("auto_updates"),
    }
}

/// `defaults read "/Library/Managed Preferences/com.apple.screensaver" askForPassword` → `1`/`0`.
pub fn screen_lock(out: Option<&str>) -> PostureCheck {
    match out.map(str::trim) {
        Some("1") => check("screen_lock", State::Ok, Value::Bool(true)),
        Some("0") => check("screen_lock", State::Warning, Value::Bool(false)),
        _ => unknown("screen_lock"),
    }
}

/// XProtect is part of macOS: present when its bundle is; on/off and real-time are not
/// readable by a fixed command → `unknown`.
pub fn antivirus(xprotect_present: bool, signature_age_days: Option<f64>) -> Vec<PostureCheck> {
    if !xprotect_present {
        return vec![unknown("av_present"), unknown("av_enabled"), unknown("av_realtime"), unknown("av_signature_age_days")];
    }
    vec![
        check("av_present", State::Ok, Value::String("XProtect".into())),
        unknown("av_enabled"),
        unknown("av_realtime"),
        super::posture::signature_age(signature_age_days, XPROTECT_OK_DAYS),
    ]
}

#[cfg(target_os = "macos")]
mod gather_macos {
    use super::super::cmd;
    use super::super::posture;
    use super::*;
    use std::path::Path;

    fn stdout(program: &str, args: &[&str]) -> Option<String> {
        cmd::run(Path::new(program), args, cmd::TIMEOUT).filter(|o| o.code == Some(0)).map(|o| o.stdout)
    }

    pub fn gather(now: f64) -> Vec<PostureCheck> {
        let bundle = Path::new(XPROTECT_BUNDLE);
        let age = posture::file_mtime(&bundle.join("Contents/Info.plist")).and_then(|m| posture::age_days(now, m));
        let mut checks = antivirus(bundle.is_dir(), age);
        checks.push(firewall(stdout("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]).and_then(|o| parse_socketfilterfw(&o))));
        checks.push(disk_encryption(stdout("/usr/bin/fdesetup", &["status"]).and_then(|o| parse_fdesetup(&o))));
        checks.push(auto_updates(
            stdout("/usr/bin/defaults", &["read", "/Library/Preferences/com.apple.SoftwareUpdate"]).and_then(|o| parse_softwareupdate_prefs(&o)),
        ));
        checks.push(posture::failed_logins(None));
        checks.push(screen_lock(stdout("/usr/bin/defaults", &["read", "/Library/Managed Preferences/com.apple.screensaver", "askForPassword"]).as_deref()));
        checks
    }

    pub fn updates_pending() -> PostureCheck {
        let out = cmd::run(Path::new("/usr/sbin/softwareupdate"), &["-l"], cmd::SLOW_TIMEOUT);
        posture::updates_pending(out.and_then(|o| parse_softwareupdate(&format!("{}\n{}", o.stdout, o.stderr))))
    }
}

#[cfg(target_os = "macos")]
pub use gather_macos::{gather, updates_pending};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filevault() {
        assert_eq!(parse_fdesetup("FileVault is On.\n"), Some(FileVault::On));
        assert_eq!(parse_fdesetup("FileVault is Off.\n"), Some(FileVault::Off));
        assert_eq!(parse_fdesetup("FileVault is On.\nEncryption in progress: Percent completed = 42.1\n"), Some(FileVault::Encrypting));
        assert_eq!(parse_fdesetup("Error: This command must be run as root.\n"), None);
        assert_eq!(disk_encryption(Some(FileVault::Off)).state, "warning");
        assert_eq!(disk_encryption(None).state, "unknown");
    }

    #[test]
    fn application_firewall() {
        assert_eq!(parse_socketfilterfw("Firewall is enabled. (State = 1)\n"), Some(true));
        assert_eq!(parse_socketfilterfw("Firewall is blocking all non-essential incoming connections. (State = 2)\n"), Some(true));
        assert_eq!(parse_socketfilterfw("Firewall is disabled. (State = 0)\n"), Some(false));
        assert_eq!(parse_socketfilterfw(""), None);
        assert_eq!(firewall(Some(false)).state, "critical");
    }

    const SU_SOME: &str = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sonoma 14.2.1-23C71\n\tTitle: macOS Sonoma 14.2.1, Version: 14.2.1, Size: 1234567KiB, Recommended: YES, Action: restart, \n* Label: Safari17.2.1SonomaAuto-17.2.1\n\tTitle: Safari, Version: 17.2.1, Size: 158601KiB, Recommended: YES, \n";
    const SU_NONE: &str = "Software Update Tool\n\nFinding available software\n\nNo new software available.\n";
    const SU_OLD: &str = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n   * macOS Catalina 10.15.7 Supplemental Update-\n\tmacOS Catalina 10.15.7 Supplemental Update ( ), 1013760K [recommended] [restart]\n";

    #[test]
    fn software_update_list() {
        assert_eq!(parse_softwareupdate(SU_SOME), Some(2));
        assert_eq!(parse_softwareupdate(SU_NONE), Some(0));
        assert_eq!(parse_softwareupdate(SU_OLD), Some(1));
        assert_eq!(parse_softwareupdate("Software Update Tool\n\nFinding available software\n"), None);
    }

    #[test]
    fn automatic_updates_and_screen_lock() {
        let on = "{\n    AutomaticCheckEnabled = 1;\n    AutomaticDownload = 1;\n    CriticalUpdateInstall = 1;\n    LastSuccessfulDate = \"2026-11-07 08:12:01 +0000\";\n}\n";
        let off = "{\n    AutomaticCheckEnabled = 0;\n    LastResultCode = 2;\n}\n";
        assert_eq!(parse_softwareupdate_prefs(on), Some(true));
        assert_eq!(parse_softwareupdate_prefs(off), Some(false));
        assert_eq!(parse_softwareupdate_prefs("{\n    LastResultCode = 2;\n}\n"), Some(true));
        assert_eq!(parse_softwareupdate_prefs("Domain /Library/Preferences/com.apple.SoftwareUpdate does not exist\n"), None);
        assert_eq!(screen_lock(Some("1\n")).state, "ok");
        assert_eq!(screen_lock(Some("0\n")).state, "warning");
        assert_eq!(screen_lock(None).state, "unknown");
    }

    #[test]
    fn xprotect() {
        let c = antivirus(true, Some(12.0));
        assert_eq!(c[0].value, "XProtect");
        assert_eq!(c[1].state, "unknown");
        assert_eq!(c[3].state, "ok");
        assert_eq!(antivirus(true, Some(90.0))[3].state, "warning");
        assert!(antivirus(false, None).iter().all(|c| c.state == "unknown"));
    }
}
