// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows posture: one fixed, read-only PowerShell script per hour (Defender
//! `Get-MpComputerStatus`, Security Center antivirus products, `Get-NetFirewallProfile`,
//! `Get-BitLockerVolume` of the system drive with a `Win32_EncryptableVolume` fallback, Windows
//! Update policy, the machine inactivity limit, the count of event 4625 in 24 h) printing one JSON
//! object, plus direct registry reads (`Registry`: edition, Uninstall display names of HKLM and of
//! the loaded user hives, each loaded user's screen saver settings), and the Windows Update COM
//! search once a day. The parsers are pure and built everywhere.
#![cfg_attr(not(windows), allow(dead_code))]

use super::cmd;
use super::posture::{check, unknown, State};
use crate::protocol::{cap_text, PostureCheck, Software};
use serde_json::Value;

/// Fixed script text (never built from data). Each part fails on its own into `null`.
pub const POSTURE_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop';$r=[ordered]@{};",
    "try{$m=Get-MpComputerStatus;$r.defender=[ordered]@{enabled=[bool]$m.AntivirusEnabled;service=[bool]$m.AMServiceEnabled;",
    "realtime=[bool]$m.RealTimeProtectionEnabled;sig_age=[int]$m.AntivirusSignatureAge;mode=[string]$m.AMRunningMode}}catch{$r.defender=$null};",
    "try{$r.av_products=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct|ForEach-Object{[ordered]@{name=[string]$_.displayName;state=[int]$_.productState}})}catch{$r.av_products=$null};",
    "try{$r.firewall=@(Get-NetFirewallProfile|ForEach-Object{[ordered]@{name=[string]$_.Name;enabled=[string]$_.Enabled}})}catch{$r.firewall=$null};",
    "try{$b=Get-BitLockerVolume -MountPoint $env:SystemDrive;$r.bitlocker=[ordered]@{protection=[string]$b.ProtectionStatus;volume=[string]$b.VolumeStatus}}catch{$r.bitlocker=$null};",
    "$ns=$false;try{$v=Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter ('DriveLetter='''+$env:SystemDrive+'''');",
    "if($v){$r.bitlocker_cim=[int]$v.ProtectionStatus}else{$r.bitlocker_cim=$null}}",
    "catch{$r.bitlocker_cim=$null;$ns=(([string]$_.FullyQualifiedErrorId) -like '*0x8004100e*') -or (([string]$_.Exception.NativeErrorCode) -eq 'InvalidNamespace')};",
    "try{$r.bitlocker_missing=[bool]($ns -and -not (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue))}catch{$r.bitlocker_missing=$null};",
    "try{$k=Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -ErrorAction SilentlyContinue;$s=Get-Service -Name wuauserv;",
    "$r.au=[ordered]@{no_auto=$(if($k){$k.NoAutoUpdate}else{$null});au_options=$(if($k){$k.AUOptions}else{$null});wuauserv_start=[string]$s.StartType}}catch{$r.au=$null};",
    "try{$r.inactivity_secs=(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction SilentlyContinue).InactivityTimeoutSecs}catch{$r.inactivity_secs=$null};",
    "try{$r.failed_logins=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 10000).Count}",
    "catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$r.failed_logins=0}else{$r.failed_logins=$null}};",
    "$r|ConvertTo-Json -Compress -Depth 4"
);

/// Daily Windows Update search (read-only: lists, never downloads or installs).
pub const UPDATES_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop';try{$s=New-Object -ComObject Microsoft.Update.Session;$q=$s.CreateUpdateSearcher();",
    "$res=$q.Search('IsInstalled=0 and IsHidden=0 and Type=''Software''');[ordered]@{count=[int]$res.Updates.Count}|ConvertTo-Json -Compress}",
    "catch{[ordered]@{count=$null;error=[string]$_.Exception.Message}|ConvertTo-Json -Compress}"
);

/// Longest screen lock delay that is still `ok` (15 minutes).
pub const SCREEN_LOCK_OK_SECS: u64 = 900;
/// `av_signature_age_days` values for a third-party antivirus, whose age Windows does not report
/// (the server and the Endpoint page know both).
pub const SIGNATURES_UP_TO_DATE: &str = "up_to_date";
pub const SIGNATURES_OUT_OF_DATE: &str = "out_of_date";

/// Values read straight from the registry (no PowerShell). Empty when not readable.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Registry {
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `EditionID` (`Core*` is Home).
    pub edition: Option<String>,
    /// DisplayName of every Uninstall entry (HKLM 64/32-bit and the loaded user hives).
    pub installed: Vec<String>,
    /// One per loaded user hive whose `Control Panel\Desktop` key could be opened.
    pub desktops: Vec<Desktop>,
}

/// One user's screen saver settings (REG_SZ text as stored), with the user policy
/// (`Software\Policies\Microsoft\Windows\Control Panel\Desktop`) laid over them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Desktop {
    /// `ScreenSaveActive`
    pub active: Option<String>,
    /// `ScreenSaverIsSecure`
    pub secure: Option<String>,
    /// `ScreenSaveTimeOut` (seconds)
    pub timeout: Option<String>,
    /// `SCRNSAVE.EXE`: without a screen saver chosen, nothing runs and nothing locks
    pub saver: Option<String>,
}

impl Desktop {
    /// The user's settings with each value the policy sets taking its place.
    pub fn overlay(self, policy: Desktop) -> Desktop {
        Desktop {
            active: policy.active.or(self.active),
            secure: policy.secure.or(self.secure),
            timeout: policy.timeout.or(self.timeout),
            saver: policy.saver.or(self.saver),
        }
    }

    /// Seconds after which the screen saver starts and asks for the password; `None` when it
    /// never locks (screen saver off, not secure, none chosen or no valid timeout).
    pub fn lock_secs(&self) -> Option<u64> {
        let on = |v: &Option<String>| v.as_deref().map(str::trim) == Some("1");
        let saver = self.saver.as_deref().map(str::trim).unwrap_or("");
        if !on(&self.active) || !on(&self.secure) || saver.is_empty() {
            return None;
        }
        self.timeout.as_deref()?.trim().parse::<u64>().ok().filter(|n| *n > 0)
    }
}

/// A loaded hive of a real account under HKEY_USERS (`S-1-5-21-…`, not its `_Classes` twin).
pub fn is_user_hive(name: &str) -> bool {
    name.starts_with("S-1-5-21-") && name.len() <= 184 && name.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

/// Drops duplicates by (name, version), keeping the first one seen (machine-wide entries are read
/// before per-user ones), sorts by name and version, and keeps at most `max`.
pub fn dedupe_software(list: Vec<Software>, max: usize) -> Vec<Software> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<Software> = list.into_iter().filter(|s| seen.insert((s.name.clone(), s.version.clone()))).collect();
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    out.truncate(max);
    out
}

/// Home editions: `Core`, `CoreN`, `CoreSingleLanguage`, `CoreCountrySpecific`.
pub fn is_home_edition(edition: Option<&str>) -> bool {
    edition.is_some_and(|e| e.trim().to_ascii_lowercase().starts_with("core"))
}

/// Security Center `productState`: (enabled, signatures up to date).
pub fn decode_product_state(state: u64) -> (bool, bool) {
    (((state >> 12) & 0xF) == 1, ((state >> 4) & 0xF) == 0)
}

fn flag(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

fn is_defender(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("windows defender") || n.contains("microsoft defender")
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase).collect()
}

/// Whether a Security Center product is really installed. Security Center keeps products that
/// were removed badly (a leftover "Norton Security Ultra" with no Norton installed), so a product
/// counts only when its vendor (first word of its name, case-insensitive) is a word of some
/// Uninstall DisplayName ("Avast Antivirus" ↔ "Avast Free Antivirus"). Defender is part of
/// Windows and has no Uninstall entry; with no Uninstall name readable nothing is ignored.
pub fn av_installed(product: &str, installed: &[String]) -> bool {
    if installed.is_empty() || is_defender(product) {
        return true;
    }
    let Some(vendor) = words(product).into_iter().next() else { return false };
    installed.iter().any(|name| words(name).contains(&vendor))
}

struct Product {
    name: String,
    on: bool,
    fresh: bool,
}

fn names(list: &[&Product]) -> String {
    list.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")
}

/// `av_present`: the active installed products (or the installed ones when none is active),
/// `warning` with `multiple: ` when 2+ third-party products are on. `av_realtime`: Defender's own
/// flag, else the active installed third-party products, never a Security Center leftover.
pub fn antivirus(r: &Value, installed: &[String]) -> Vec<PostureCheck> {
    let defender = r.get("defender").filter(|d| d.is_object());
    let products: Option<Vec<Product>> = r.get("av_products").and_then(Value::as_array).map(|list| {
        list.iter()
            .filter_map(|p| {
                let (on, fresh) = decode_product_state(p.get("state")?.as_u64()?);
                Some(Product { name: p.get("name").and_then(Value::as_str).unwrap_or("").to_string(), on, fresh })
            })
            .filter(|p| av_installed(&p.name, installed))
            .collect()
    });
    let d = |k: &str| defender.and_then(|d| d.get(k)).and_then(flag);
    let all: Vec<&Product> = products.iter().flatten().collect();
    let active: Vec<&Product> = all.iter().copied().filter(|p| p.on).collect();
    let third_party: Vec<&Product> = active.iter().copied().filter(|p| !is_defender(&p.name)).collect();
    let known = defender.is_some() || products.is_some();

    let present = if third_party.len() >= 2 {
        check("av_present", State::Warning, Value::String(cap_text(&format!("multiple: {}", names(&active)))))
    } else if !active.is_empty() {
        check("av_present", State::Ok, Value::String(cap_text(&names(&active))))
    } else if !all.is_empty() {
        check("av_present", State::Ok, Value::String(cap_text(&names(&all))))
    } else if d("service") == Some(true) {
        check("av_present", State::Ok, Value::String("Microsoft Defender".into()))
    } else if known {
        check("av_present", State::Critical, Value::Bool(false))
    } else {
        unknown("av_present")
    };
    let any_on = d("enabled") == Some(true) || !active.is_empty();
    let enabled = if any_on {
        check("av_enabled", State::Ok, Value::Bool(true))
    } else if known {
        check("av_enabled", State::Critical, Value::Bool(false))
    } else {
        unknown("av_enabled")
    };
    let realtime = match (d("realtime"), third_party.is_empty()) {
        (Some(true), _) => check("av_realtime", State::Ok, Value::Bool(true)),
        (_, false) => check("av_realtime", State::Ok, Value::String(cap_text(&names(&third_party)))),
        (Some(false), true) => check("av_realtime", State::Warning, Value::Bool(false)),
        (None, true) => unknown("av_realtime"),
    };
    let defender_active = d("enabled") == Some(true) && third_party.is_empty();
    let signature = if defender_active {
        super::posture::signature_age(defender.and_then(|d| d.get("sig_age")).and_then(Value::as_f64), 3.0)
    } else if let Some(first) = third_party.first() {
        // a third-party antivirus tells Security Center only "up to date or not", never the age
        let (state, value) = if first.fresh { (State::Ok, SIGNATURES_UP_TO_DATE) } else { (State::Warning, SIGNATURES_OUT_OF_DATE) };
        check("av_signature_age_days", state, Value::String(value.into()))
    } else {
        unknown("av_signature_age_days")
    };
    vec![present, enabled, realtime, signature]
}

/// Every profile on → `ok`; any off → `critical` (value: the profiles that are off).
pub fn firewall(r: &Value) -> PostureCheck {
    let Some(list) = r.get("firewall").and_then(Value::as_array).filter(|l| !l.is_empty()) else { return unknown("firewall_enabled") };
    let mut off = Vec::new();
    for p in list {
        match p.get("enabled").and_then(flag) {
            Some(true) => {}
            Some(false) => off.push(p.get("name").and_then(Value::as_str).unwrap_or("?").to_string()),
            None => return unknown("firewall_enabled"),
        }
    }
    if off.is_empty() {
        check("firewall_enabled", State::Ok, Value::Bool(true))
    } else {
        check("firewall_enabled", State::Critical, Value::String(format!("off: {}", off.join(", "))))
    }
}

/// System drive encryption. `Get-BitLockerVolume` first, `Win32_EncryptableVolume`
/// `ProtectionStatus` (0 off, 1 on, 2 unknown) when the cmdlet failed. Home editions have no
/// BitLocker, only "Device Encryption" (BitLocker underneath, same status): values
/// `device_encryption_on` (ok), `device_encryption_off` (warning), `home_edition` (unknown, when
/// neither source is readable). Windows Server without the BitLocker feature (no cmdlet and no
/// `MicrosoftVolumeEncryption` namespace, `bitlocker_missing`): `bitlocker_not_installed` (warning).
pub fn disk_encryption(r: &Value, edition: Option<&str>) -> PostureCheck {
    let b = r.get("bitlocker");
    let protection = b.and_then(|b| b.get("protection")).and_then(Value::as_str).filter(|p| matches!(*p, "On" | "Off")).or_else(|| {
        match r.get("bitlocker_cim").and_then(Value::as_u64) {
            Some(1) => Some("On"),
            Some(0) => Some("Off"),
            _ => None,
        }
    });
    if is_home_edition(edition) {
        return match protection {
            Some("On") => check("disk_encryption", State::Ok, Value::String("device_encryption_on".into())),
            Some(_) => check("disk_encryption", State::Warning, Value::String("device_encryption_off".into())),
            None => check("disk_encryption", State::Unknown, Value::String("home_edition".into())),
        };
    }
    match protection {
        Some("On") => check("disk_encryption", State::Ok, Value::Bool(true)),
        Some(_) => {
            let volume = b.and_then(|b| b.get("volume")).and_then(Value::as_str).unwrap_or("");
            check("disk_encryption", State::Warning, if volume.is_empty() { Value::Bool(false) } else { Value::String(volume.into()) })
        }
        None if r.get("bitlocker_missing").and_then(Value::as_bool) == Some(true) => {
            check("disk_encryption", State::Warning, Value::String("bitlocker_not_installed".into()))
        }
        None => unknown("disk_encryption"),
    }
}

pub fn auto_updates(r: &Value) -> PostureCheck {
    let Some(au) = r.get("au").filter(|a| a.is_object()) else { return unknown("auto_updates") };
    if au.get("no_auto").and_then(Value::as_u64) == Some(1) {
        return check("auto_updates", State::Warning, Value::String("disabled by policy".into()));
    }
    if au.get("wuauserv_start").and_then(Value::as_str) == Some("Disabled") {
        return check("auto_updates", State::Warning, Value::String("update service disabled".into()));
    }
    match au.get("au_options").and_then(Value::as_u64) {
        Some(2) => check("auto_updates", State::Warning, Value::String("notify only".into())),
        Some(_) => check("auto_updates", State::Ok, Value::String("policy".into())),
        None => check("auto_updates", State::Ok, Value::String("default".into())),
    }
}

/// Effective screen lock. The machine inactivity limit ("Interactive logon: Machine inactivity
/// limit", `InactivityTimeoutSecs`, 0 = none) locks every session; each loaded user's secure
/// screen saver locks that user's session. A user's effective delay is the shorter of the two.
/// Every user (or, with no user hive loaded, the machine limit) locking within 15 min → `ok`,
/// otherwise `warning`. Value: the longest effective delay in seconds, or `false` when some
/// user's screen never locks. `unknown` only when nothing is readable.
pub fn screen_lock(r: &Value, desktops: &[Desktop]) -> PostureCheck {
    let raw_policy = r.get("inactivity_secs").and_then(Value::as_u64);
    let policy = raw_policy.filter(|n| *n > 0);
    let verdict = |secs: u64| check("screen_lock", if secs <= SCREEN_LOCK_OK_SECS { State::Ok } else { State::Warning }, secs.into());
    if desktops.is_empty() {
        return match (policy, raw_policy) {
            (Some(n), _) => verdict(n),
            (None, Some(n)) => check("screen_lock", State::Warning, n.into()),
            (None, None) => unknown("screen_lock"),
        };
    }
    let effective: Option<Vec<u64>> = desktops
        .iter()
        .map(|d| match (d.lock_secs(), policy) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
        .collect();
    match effective {
        Some(list) => verdict(list.into_iter().max().unwrap_or(0)),
        None => check("screen_lock", State::Warning, Value::Bool(false)),
    }
}

/// The posture script's JSON plus the registry values → checks (all `unknown` when nothing is
/// readable).
pub fn parse_posture(json: &str, reg: &Registry) -> Vec<PostureCheck> {
    let r: Value = serde_json::from_str(json.trim()).unwrap_or(Value::Null);
    let mut checks = antivirus(&r, &reg.installed);
    checks.push(firewall(&r));
    checks.push(disk_encryption(&r, reg.edition.as_deref()));
    checks.push(auto_updates(&r));
    checks.push(super::posture::failed_logins(r.get("failed_logins").and_then(Value::as_u64)));
    checks.push(screen_lock(&r, &reg.desktops));
    checks
}

pub fn parse_updates(json: &str) -> Option<u64> {
    serde_json::from_str::<Value>(json.trim()).ok()?.get("count")?.as_u64()
}

/// Characters of stderr and of stdout kept in a failure note.
pub const NOTE_STDERR_CHARS: usize = 300;
pub const NOTE_STDOUT_CHARS: usize = 200;

/// `text` on one line: control characters become spaces, runs of spaces one, at most `max` chars.
pub fn one_line(text: &str, max: usize) -> String {
    let spaced: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max).collect()
}

/// One `agent.log` line telling why a PowerShell script (`what`) gave no usable result, `None`
/// when it did: it could not start, timed out, ended with an exit code other than 0 (with the
/// start of stderr), or printed something that is not JSON or that `usable` refuses.
pub fn failure_note(what: &str, run: &Result<cmd::Output, cmd::Failure>, usable: impl Fn(&Value) -> bool) -> Option<String> {
    let why = match run {
        Err(cmd::Failure::NotStarted(e)) => format!("could not start ({})", one_line(e, NOTE_STDERR_CHARS)),
        Err(cmd::Failure::TimedOut(t)) => format!("timed out after {} s", t.as_secs()),
        Ok(o) if o.code != Some(0) => {
            let code = o.code.map_or_else(|| "none".to_string(), |c| c.to_string());
            format!("exit code {code}, stderr: {}", one_line(&o.stderr, NOTE_STDERR_CHARS))
        }
        Ok(o) => match serde_json::from_str::<Value>(o.stdout.trim()) {
            Err(_) => format!("output not JSON: {}", one_line(&o.stdout, NOTE_STDOUT_CHARS)),
            Ok(v) if !usable(&v) => format!("output without a result: {}", one_line(&o.stdout, NOTE_STDOUT_CHARS)),
            Ok(_) => return None,
        },
    };
    Some(format!("{what} gave no result: {why}"))
}

#[cfg(windows)]
mod gather_windows {
    use super::super::posture;
    use super::*;
    use crate::win::registry::Key;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS};

    /// The script goes to `-Command` in clear text, never `-EncodedCommand`: antivirus behaviour
    /// shields (seen with Avast) kill an unknown service that starts an encoded PowerShell and
    /// delete the service. The scripts hold no double quote, so the command line needs no escaping.
    fn powershell(script: &str, timeout: std::time::Duration) -> Result<cmd::Output, cmd::Failure> {
        let exe = cmd::system32(r"WindowsPowerShell\v1.0\powershell.exe");
        cmd::run_checked(&exe, &["-NoProfile", "-NonInteractive", "-Command", script], timeout)
    }

    /// The stdout of a run that ended with exit code 0.
    fn stdout(run: Result<cmd::Output, cmd::Failure>) -> Option<String> {
        run.ok().filter(|o| o.code == Some(0)).map(|o| o.stdout)
    }

    fn desktop(sid: &str, path: &str) -> Option<Desktop> {
        let key = Key::open(HKEY_USERS, &format!(r"{sid}\{path}"))?;
        Some(Desktop {
            active: key.text("", "ScreenSaveActive"),
            secure: key.text("", "ScreenSaverIsSecure"),
            timeout: key.text("", "ScreenSaveTimeOut"),
            saver: key.text("", "SCRNSAVE.EXE"),
        })
    }

    fn registry() -> Registry {
        let edition = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").and_then(|k| k.string("", "EditionID"));
        let installed = crate::win::software::installed().map(|l| l.into_iter().map(|s| s.name).collect()).unwrap_or_default();
        let desktops = crate::win::software::user_hives()
            .iter()
            .filter_map(|sid| {
                let own = desktop(sid, r"Control Panel\Desktop")?;
                let policy = desktop(sid, r"Software\Policies\Microsoft\Windows\Control Panel\Desktop").unwrap_or_default();
                Some(own.overlay(policy))
            })
            .collect();
        Registry { edition, installed, desktops }
    }

    /// The checks, and why the posture script gave nothing usable (`None` when it did).
    pub fn gather(_now: f64) -> (Vec<PostureCheck>, Option<String>) {
        let run = powershell(POSTURE_SCRIPT, cmd::TIMEOUT);
        let note = failure_note("Windows posture script", &run, Value::is_object);
        (parse_posture(&stdout(run).unwrap_or_default(), &registry()), note)
    }

    /// The check, and why the update search gave no count (`None` when it did).
    pub fn updates_pending() -> (PostureCheck, Option<String>) {
        let run = powershell(UPDATES_SCRIPT, cmd::SLOW_TIMEOUT);
        let note = failure_note("Windows update search", &run, |v| v.get("count").and_then(Value::as_u64).is_some());
        (posture::updates_pending(stdout(run).and_then(|o| parse_updates(&o))), note)
    }
}

#[cfg(windows)]
pub use gather_windows::{gather, updates_pending};

#[cfg(test)]
#[path = "posture_windows_tests.rs"]
mod tests;
