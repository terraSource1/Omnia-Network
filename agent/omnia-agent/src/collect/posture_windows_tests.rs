// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows posture parsers on sample output of the fixed scripts (the JSON shape
//! `ConvertTo-Json -Compress` prints for them on Windows PowerShell 5.1).

use super::*;
use serde_json::json;

// Windows 11 Pro, Defender on, BitLocker on, firewall on, no update policy, 3 failed logins
const WIN11: &str = r#"{"defender":{"enabled":true,"service":true,"realtime":true,"sig_age":0,"mode":"Normal"},"av_products":[{"name":"Windows Defender","state":397568}],"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}],"bitlocker":{"protection":"On","volume":"FullyEncrypted"},"au":{"no_auto":null,"au_options":null,"wuauserv_start":"Manual"},"inactivity_secs":null,"failed_logins":3}"#;
// Windows 10 with a third-party AV (Defender passive), public firewall off, BitLocker off,
// updates disabled by policy, inactivity limit 600 s, many failed logins
const WIN10_THIRD_PARTY: &str = r#"{"defender":{"enabled":false,"service":true,"realtime":false,"sig_age":12,"mode":"Passive Mode"},"av_products":[{"name":"Windows Defender","state":393472},{"name":"ESET Security","state":266240}],"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"False"}],"bitlocker":{"protection":"Off","volume":"FullyDecrypted"},"au":{"no_auto":1,"au_options":4,"wuauserv_start":"Manual"},"inactivity_secs":600,"failed_logins":154}"#;
// Windows Server 2022 Core: no Security Center, no BitLocker feature, event log not readable
const SERVER_CORE: &str = r#"{"defender":{"enabled":false,"service":false,"realtime":false,"sig_age":65535,"mode":"Not running"},"av_products":null,"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}],"bitlocker":null,"au":{"no_auto":null,"au_options":2,"wuauserv_start":"Manual"},"inactivity_secs":0,"failed_logins":null}"#;

fn states(checks: &[PostureCheck]) -> Vec<(&str, &str)> {
    checks.iter().map(|c| (c.id.as_str(), c.state.as_str())).collect()
}

#[test]
fn a_well_protected_windows_11() {
    let c = parse_posture(WIN11, &Registry::default());
    assert_eq!(
        states(&c),
        vec![
            ("av_present", "ok"),
            ("av_enabled", "ok"),
            ("av_realtime", "ok"),
            ("av_signature_age_days", "ok"),
            ("firewall_enabled", "ok"),
            ("disk_encryption", "ok"),
            ("auto_updates", "ok"),
            ("failed_logins_24h", "ok"),
            ("screen_lock", "unknown"),
        ]
    );
    assert_eq!(c[0].value, "Windows Defender");
    assert_eq!(c[6].value, "default");
}

#[test]
fn a_third_party_antivirus_and_weak_settings() {
    let c = parse_posture(WIN10_THIRD_PARTY, &Registry::default());
    let s = states(&c);
    assert_eq!(s[1], ("av_enabled", "ok"));
    assert_eq!(s[2], ("av_realtime", "ok"));
    assert_eq!(c[2].value, "ESET Security");
    assert_eq!(s[3], ("av_signature_age_days", "ok"));
    assert_eq!(c[3].value, json!("up_to_date"));
    assert_eq!(s[4], ("firewall_enabled", "critical"));
    assert_eq!(c[4].value, "off: Public");
    assert_eq!((s[5].1, c[5].value.as_str()), ("warning", Some("FullyDecrypted")));
    assert_eq!((s[6].1, c[6].value.as_str()), ("warning", Some("disabled by policy")));
    assert_eq!((s[7].1, &c[7].value), ("warning", &serde_json::json!(154)));
    assert_eq!((s[8].1, &c[8].value), ("ok", &serde_json::json!(600)));
}

#[test]
fn a_server_without_antivirus() {
    let checks = parse_posture(SERVER_CORE, &Registry::default());
    let s = states(&checks).into_iter().map(|(_, st)| st).collect::<Vec<_>>();
    assert_eq!(s, vec!["critical", "critical", "warning", "unknown", "ok", "unknown", "warning", "unknown", "warning"]);
}

#[test]
fn nothing_readable_is_unknown_never_ok() {
    for out in ["", "powershell: not found", "null", "{}"] {
        let c = parse_posture(out, &Registry::default());
        assert_eq!(c.len(), 9);
        assert!(c.iter().all(|c| c.state == "unknown"), "{out}: {c:?}");
    }
}

#[test]
fn product_state_updates_and_encoding() {
    assert_eq!(decode_product_state(397_568), (true, true));
    assert_eq!(decode_product_state(393_472), (false, true));
    assert_eq!(decode_product_state(397_584), (true, false));
    assert_eq!(parse_updates("{\"count\":5}\r\n"), Some(5));
    assert_eq!(parse_updates("{\"count\":null}"), None);
    assert_eq!(parse_updates(""), None);
    assert!(!POSTURE_SCRIPT.contains('"') && !UPDATES_SCRIPT.contains('"'));
}

// A Windows 11 Home test PC (build 26200): Defender passive, Avast on, a leftover
// "Norton Security Ultra" still in Security Center (Norton not installed), BitLocker cmdlet says
// FullyDecrypted, default screen saver settings (none chosen).
const WIN_HOME: &str = r#"{"defender":{"enabled":false,"service":true,"realtime":false,"sig_age":1,"mode":"Passive Mode"},"av_products":[{"name":"Windows Defender","state":393472},{"name":"Norton Security Ultra","state":266240},{"name":"Avast Antivirus","state":266240}],"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}],"bitlocker":{"protection":"Off","volume":"FullyDecrypted"},"bitlocker_cim":0,"au":{"no_auto":null,"au_options":null,"wuauserv_start":"Manual"},"inactivity_secs":null,"failed_logins":0}"#;

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn desk(active: &str, secure: &str, timeout: &str, saver: &str) -> Desktop {
    let opt = |v: &str| (!v.is_empty()).then(|| v.to_string());
    Desktop { active: opt(active), secure: opt(secure), timeout: opt(timeout), saver: opt(saver) }
}

fn home_registry() -> Registry {
    Registry {
        edition: Some("Core".into()),
        installed: names(&["Avast Free Antivirus", "Google Chrome", "Microsoft Edge", "OEM Care Center"]),
        desktops: vec![desk("1", "0", "900", "")],
    }
}

fn get<'a>(checks: &'a [PostureCheck], id: &str) -> (&'a str, &'a Value) {
    let c = checks.iter().find(|c| c.id == id).unwrap();
    (c.state.as_str(), &c.value)
}

#[test]
fn a_third_party_antivirus_with_old_signatures_is_a_warning() {
    // 266256 = on (0x1000) and "out of date" (0x10): Security Center gives no age, only the flag
    let old = WIN10_THIRD_PARTY.replace("266240", "266256");
    let c = parse_posture(&old, &Registry::default());
    assert_eq!(c[3].id, "av_signature_age_days");
    assert_eq!((c[3].state.as_str(), &c[3].value), ("warning", &json!("out_of_date")));
}

#[test]
fn a_security_center_leftover_is_ignored() {
    let c = parse_posture(WIN_HOME, &home_registry());
    assert_eq!(get(&c, "av_present"), ("ok", &json!("Avast Antivirus")));
    assert_eq!(get(&c, "av_enabled"), ("ok", &json!(true)));
    assert_eq!(get(&c, "av_realtime"), ("ok", &json!("Avast Antivirus")));
    // Avast tells Security Center "up to date" but not the age: not a number, not "—"
    assert_eq!(get(&c, "av_signature_age_days"), ("ok", &json!("up_to_date")));
    assert_eq!(get(&c, "disk_encryption"), ("warning", &json!("device_encryption_off")));
    assert_eq!(get(&c, "screen_lock"), ("warning", &json!(false)));
    // without the Uninstall list nothing can be ruled out: both stay, so it is "multiple"
    let c = parse_posture(WIN_HOME, &Registry::default());
    assert_eq!(get(&c, "av_present"), ("warning", &json!("multiple: Norton Security Ultra, Avast Antivirus")));
}

#[test]
fn two_active_installed_antivirus_products_are_a_warning() {
    let reg = Registry { installed: names(&["AVAST Free Antivirus", "ESET Security", "Norton 360"]), ..Registry::default() };
    let c = parse_posture(WIN_HOME, &reg);
    assert_eq!(get(&c, "av_present"), ("warning", &json!("multiple: Norton Security Ultra, Avast Antivirus")));
    assert_eq!(get(&c, "av_realtime"), ("ok", &json!("Norton Security Ultra, Avast Antivirus")));
    let two = r#"{"defender":{"enabled":false,"service":true,"realtime":false},"av_products":[{"name":"Windows Defender","state":393472},{"name":"ESET Security","state":266240},{"name":"Avast Antivirus","state":266240}]}"#;
    let c = parse_posture(two, &reg);
    assert_eq!(get(&c, "av_present"), ("warning", &json!("multiple: ESET Security, Avast Antivirus")));
}

#[test]
fn defender_only_and_installed_matching() {
    let reg = Registry { installed: names(&["Google Chrome"]), ..Registry::default() };
    let c = parse_posture(WIN11, &reg);
    assert_eq!(get(&c, "av_present"), ("ok", &json!("Windows Defender")));
    assert_eq!(get(&c, "av_realtime"), ("ok", &json!(true)));
    assert!(av_installed("Windows Defender", &reg.installed));
    assert!(!av_installed("Norton Security Ultra", &names(&["NortonLifeLock Utility", "Avast Free Antivirus"])));
    assert!(av_installed("G DATA Total Security", &names(&["G DATA TOTAL SECURITY"])));
    assert!(av_installed("anything", &[]));
    // only a leftover and Defender off: Defender is still present, nothing is enabled
    let leftover = r#"{"defender":{"enabled":false,"service":true,"realtime":false},"av_products":[{"name":"Windows Defender","state":393472},{"name":"Norton Security Ultra","state":266240}]}"#;
    let c = parse_posture(leftover, &reg);
    assert_eq!(get(&c, "av_present"), ("ok", &json!("Windows Defender")));
    assert_eq!(get(&c, "av_enabled").0, "critical");
    assert_eq!(get(&c, "av_realtime"), ("warning", &json!(false)));
}

#[test]
fn home_edition_device_encryption() {
    let home = |edition: &str| Registry { edition: Some(edition.into()), ..Registry::default() };
    let on = r#"{"bitlocker":{"protection":"On","volume":"FullyEncrypted"}}"#;
    let cim_on = r#"{"bitlocker":null,"bitlocker_cim":1}"#;
    let none = r#"{"bitlocker":null,"bitlocker_cim":null}"#;
    let cim_unknown = r#"{"bitlocker":null,"bitlocker_cim":2}"#;
    let disk = |json: &str, reg: &Registry| {
        let c = parse_posture(json, reg);
        let (s, v) = get(&c, "disk_encryption");
        (s.to_string(), v.clone())
    };
    assert_eq!(disk(on, &home("Core")), ("ok".into(), json!("device_encryption_on")));
    assert_eq!(disk(cim_on, &home("CoreSingleLanguage")), ("ok".into(), json!("device_encryption_on")));
    assert_eq!(disk(WIN_HOME, &home("CoreCountrySpecific")), ("warning".into(), json!("device_encryption_off")));
    assert_eq!(disk(none, &home("CoreN")), ("unknown".into(), json!("home_edition")));
    assert_eq!(disk(cim_unknown, &home("Core")), ("unknown".into(), json!("home_edition")));
    // Pro and unknown editions keep the BitLocker values
    assert_eq!(disk(r#"{"bitlocker":null,"bitlocker_cim":0}"#, &home("Professional")), ("warning".into(), json!(false)));
    assert_eq!(disk(WIN_HOME, &Registry::default()), ("warning".into(), json!("FullyDecrypted")));
    assert_eq!(disk(none, &home("Enterprise")), ("unknown".into(), Value::Null));
}

#[test]
fn screen_saver_variants() {
    let lock = |json: &str, desktops: Vec<Desktop>| {
        let c = screen_lock(&serde_json::from_str(json).unwrap(), &desktops);
        (c.state, c.value)
    };
    let secure = |secs: &str| desk("1", "1", secs, "C:\\Windows\\system32\\scrnsave.scr");
    let none = "{}";
    assert_eq!(lock(none, vec![secure("300"), secure("600")]), ("ok".into(), json!(600)));
    assert_eq!(lock(none, vec![secure("300"), secure("1200")]), ("warning".into(), json!(1200)));
    assert_eq!(lock(none, vec![secure("300"), desk("1", "0", "300", "x.scr")]), ("warning".into(), json!(false)));
    // Windows 11 defaults: ScreenSaveActive 1 but no screen saver chosen
    assert_eq!(lock(none, vec![desk("1", "1", "600", "")]), ("warning".into(), json!(false)));
    assert_eq!(lock(none, vec![desk("0", "1", "600", "x.scr")]), ("warning".into(), json!(false)));
    assert_eq!(lock(none, vec![desk("", "", "", "")]), ("warning".into(), json!(false)));
    // the machine limit covers users without a lock and shortens long ones
    assert_eq!(lock(r#"{"inactivity_secs":600}"#, vec![desk("1", "0", "", "")]), ("ok".into(), json!(600)));
    assert_eq!(lock(r#"{"inactivity_secs":1800}"#, vec![secure("300")]), ("ok".into(), json!(300)));
    assert_eq!(lock(r#"{"inactivity_secs":1800}"#, vec![]), ("warning".into(), json!(1800)));
    assert_eq!(lock(r#"{"inactivity_secs":0}"#, vec![secure("120")]), ("ok".into(), json!(120)));
    assert_eq!(lock(r#"{"inactivity_secs":0}"#, vec![]), ("warning".into(), json!(0)));
    assert_eq!(lock(none, vec![]), ("unknown".into(), Value::Null));
    // the user policy wins over the user's own choice
    let own = desk("1", "0", "1200", "x.scr");
    let policy = desk("", "1", "600", "");
    assert_eq!(own.clone().overlay(policy).lock_secs(), Some(600));
    assert_eq!(own.overlay(Desktop::default()).lock_secs(), None);
}

fn sw(name: &str, version: &str, kind: &str) -> Software {
    Software { name: name.into(), version: version.into(), publisher: String::new(), kind: kind.into() }
}

#[test]
fn per_user_software_is_deduplicated() {
    let list = vec![
        sw("Zoom", "6.1", "app"),
        sw("7-Zip 23.01", "23.01", "app"),
        sw("Spotify", "1.2.48", "user"),
        sw("7-Zip 23.01", "23.01", "user"),
        sw("Microsoft Teams", "24.1", "user"),
        sw("Microsoft Teams", "25.0", "user"),
        sw("Spotify", "1.2.48", "user"),
    ];
    let out = dedupe_software(list.clone(), 2000);
    let got: Vec<(&str, &str, &str)> = out.iter().map(|s| (s.name.as_str(), s.version.as_str(), s.kind.as_str())).collect();
    assert_eq!(
        got,
        vec![
            ("7-Zip 23.01", "23.01", "app"),
            ("Microsoft Teams", "24.1", "user"),
            ("Microsoft Teams", "25.0", "user"),
            ("Spotify", "1.2.48", "user"),
            ("Zoom", "6.1", "app"),
        ]
    );
    assert_eq!(dedupe_software(list, 2).len(), 2);
    assert_eq!(serde_json::to_value(&out[0]).unwrap(), json!({"name": "7-Zip 23.01", "version": "23.01", "publisher": "", "kind": "app"}));
}

#[test]
fn only_real_user_hives_are_read() {
    assert!(is_user_hive("S-1-5-21-3623811015-3361044348-30300820-1001"));
    for name in [".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-21-3623811015-3361044348-30300820-1001_Classes", "S-1-5-21-1\\..\\x", ""] {
        assert!(!is_user_hive(name), "{name}");
    }
}

#[test]
fn edition_names() {
    for e in ["Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific", "core"] {
        assert!(is_home_edition(Some(e)), "{e}");
    }
    for e in ["Professional", "Enterprise", "Education", "ServerStandard", ""] {
        assert!(!is_home_edition(Some(e)), "{e}");
    }
    assert!(!is_home_edition(None));
}

fn ran(code: Option<i32>, stdout: &str, stderr: &str) -> Result<cmd::Output, cmd::Failure> {
    Ok(cmd::Output { code, stdout: stdout.into(), stderr: stderr.into() })
}

#[test]
fn a_script_without_a_usable_result_says_why_on_one_line() {
    let any = |_: &Value| true;
    let note = |run| failure_note("Windows posture script", &run, Value::is_object);
    assert_eq!(note(ran(Some(0), WIN11, "")), None);
    assert_eq!(
        note(Err(cmd::Failure::NotStarted("Access is denied. (os error 5)".into()))).as_deref(),
        Some("Windows posture script gave no result: could not start (Access is denied. (os error 5))")
    );
    assert_eq!(
        note(Err(cmd::Failure::TimedOut(std::time::Duration::from_secs(30)))).as_deref(),
        Some("Windows posture script gave no result: timed out after 30 s")
    );
    let stderr = format!("Get-MpComputerStatus : Access denied\r\n\tAt line:1 char:1\u{1b}[0m\r\n{}", "x".repeat(400));
    let exit = note(ran(Some(1), "", &stderr)).unwrap();
    assert!(exit.starts_with("Windows posture script gave no result: exit code 1, stderr: Get-MpComputerStatus : Access denied At line:1 char:1 [0m xxx"), "{exit}");
    assert_eq!(exit.len(), "Windows posture script gave no result: exit code 1, stderr: ".len() + NOTE_STDERR_CHARS);
    assert!(!exit.chars().any(char::is_control));
    assert_eq!(note(ran(None, "", "")).as_deref(), Some("Windows posture script gave no result: exit code none, stderr: "));
    let garbage = format!("WARNING: something\r\n{}", "y".repeat(300));
    let not_json = note(ran(Some(0), &garbage, "")).unwrap();
    assert!(not_json.starts_with("Windows posture script gave no result: output not JSON: WARNING: something yyy"), "{not_json}");
    assert_eq!(not_json.chars().count(), "Windows posture script gave no result: output not JSON: ".len() + NOTE_STDOUT_CHARS);
    assert_eq!(note(ran(Some(0), "", "")).as_deref(), Some("Windows posture script gave no result: output not JSON: "));
    assert_eq!(note(ran(Some(0), "[1,2]", "")).as_deref(), Some("Windows posture script gave no result: output without a result: [1,2]"));
    assert_eq!(failure_note("x", &ran(Some(0), "[1,2]", ""), any), None);
}

#[test]
fn an_update_search_without_a_count_is_noted_with_its_error() {
    let has_count = |v: &Value| v.get("count").and_then(Value::as_u64).is_some();
    assert_eq!(failure_note("Windows update search", &ran(Some(0), "{\"count\":5}\r\n", ""), has_count), None);
    assert_eq!(
        failure_note("Windows update search", &ran(Some(0), "{\"count\":null,\"error\":\"Exception from HRESULT: 0x8024402C\"}", ""), has_count).as_deref(),
        Some("Windows update search gave no result: output without a result: {\"count\":null,\"error\":\"Exception from HRESULT: 0x8024402C\"}")
    );
    assert_eq!(one_line("  a\r\n\tb  ", 10), "a b");
    assert_eq!(one_line("àèìòù", 3), "àèì");
}

#[test]
fn windows_server_without_the_bitlocker_feature() {
    let server = Registry { edition: Some("ServerStandardEval".into()), ..Registry::default() };
    let disk = |json: &str| {
        let c = parse_posture(json, &server);
        let (s, v) = get(&c, "disk_encryption");
        (s.to_string(), v.clone())
    };
    // the Windows Server 2025 VM: no cmdlet, no MicrosoftVolumeEncryption namespace
    assert_eq!(disk(r#"{"bitlocker":null,"bitlocker_cim":null,"bitlocker_missing":true}"#), ("warning".into(), json!("bitlocker_not_installed")));
    // the feature is there but could not be read: still unknown, never "not installed"
    assert_eq!(disk(r#"{"bitlocker":null,"bitlocker_cim":null,"bitlocker_missing":false}"#), ("unknown".into(), Value::Null));
    assert_eq!(disk(r#"{"bitlocker":null,"bitlocker_cim":null,"bitlocker_missing":null}"#), ("unknown".into(), Value::Null));
    assert_eq!(disk(SERVER_CORE), ("unknown".into(), Value::Null));
    // a reading always wins over the flag
    assert_eq!(disk(r#"{"bitlocker":null,"bitlocker_cim":1,"bitlocker_missing":true}"#), ("ok".into(), json!(true)));
    // the script asks for the flag in its own try, without double quotes
    assert!(POSTURE_SCRIPT.contains("$r.bitlocker_missing=") && POSTURE_SCRIPT.contains("catch{$r.bitlocker_missing=$null}"));
}
