// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Installed software for `POST /api/endpoint/software`, in the shape the server's vulnerability
//! check reads (the same as `backend/tools/omnia_server_agent.py`): `{"os": {"id",
//! "version_id"}, "software": [{name, version, publisher, kind}]}`, the whole list in ONE message
//! (the server replaces the agent's list with every message).
//!
//! - Linux: `dpkg-query -W` (installed packages only), else `rpm -qa --queryformat`; `os` from
//!   `/etc/os-release`.
//! - macOS: `system_profiler SPApplicationsDataType -json` (the applications, not system parts).

use serde_json::{json, Value};

/// Packages per list at most (the server keeps 5000, 2500 in lite mode).
pub const MAX_ENTRIES: usize = 5000;
const NAME_MAX: usize = 200;
const VERSION_MAX: usize = 64;
const PUBLISHER_MAX: usize = 128;

fn cap(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

fn entry(name: &str, version: &str, publisher: &str, kind: &str) -> Option<Value> {
    let name = cap(name, NAME_MAX);
    let version = cap(version, VERSION_MAX);
    // dpkg: "Ubuntu Developers <ubuntu-devel@...>" → the name only; rpm: "(none)" → empty
    let publisher = publisher.split('<').next().unwrap_or("").trim();
    let publisher = if publisher == "(none)" { "" } else { publisher };
    (!name.is_empty() && !version.is_empty()).then(|| json!({ "name": name, "version": version, "publisher": cap(publisher, PUBLISHER_MAX), "kind": kind }))
}

fn finish(mut list: Vec<Value>) -> Vec<Value> {
    list.sort_by(|a, b| (a["name"].as_str(), a["version"].as_str()).cmp(&(b["name"].as_str(), b["version"].as_str())));
    list.dedup_by(|a, b| a["name"] == b["name"] && a["version"] == b["version"]);
    list.truncate(MAX_ENTRIES);
    list
}

/// `dpkg-query -W -f '${Status}\t${binary:Package}\t${Version}\t${Maintainer}\n'`: installed only
/// (`install ok installed`, `hold ok installed`), not the removed ones whose config remains.
pub fn parse_dpkg(text: &str) -> Vec<Value> {
    finish(
        text.lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split('\t').collect();
                (f.len() >= 3 && f[0].ends_with(" installed")).then(|| entry(f[1], f[2], f.get(3).copied().unwrap_or(""), "dpkg"))?
            })
            .collect(),
    )
}

/// `rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'`.
pub fn parse_rpm(text: &str) -> Vec<Value> {
    finish(
        text.lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split('\t').collect();
                (f.len() >= 2).then(|| entry(f[0], f[1], f.get(2).copied().unwrap_or(""), "rpm"))?
            })
            .collect(),
    )
}

/// `system_profiler SPApplicationsDataType -json`: name, version and the signer (or where it
/// came from). Apps without a version are left out.
pub fn parse_macos_apps(text: &str) -> Vec<Value> {
    let Ok(root) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let apps = root.get("SPApplicationsDataType").and_then(Value::as_array).cloned().unwrap_or_default();
    finish(
        apps.iter()
            .filter_map(|a| {
                let name = a.get("_name").and_then(Value::as_str)?;
                let version = a.get("version").and_then(Value::as_str)?;
                let publisher = a
                    .get("signed_by")
                    .and_then(Value::as_array)
                    .and_then(|s| s.first())
                    .and_then(Value::as_str)
                    .or_else(|| a.get("obtained_from").and_then(Value::as_str))
                    .unwrap_or("");
                let publisher = publisher.strip_prefix("Developer ID Application: ").unwrap_or(publisher);
                entry(name, version, publisher, "app")
            })
            .collect(),
    )
}

/// `{"id", "version_id"}` from an os-release text.
pub fn parse_os_release(text: &str) -> Value {
    let mut out = json!({ "id": "", "version_id": "" });
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        if key == "id" || key == "version_id" {
            out[key.as_str()] = cap(value.trim().trim_matches(['"', '\'']), 32).into();
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub fn installed() -> Result<Value, String> {
    use crate::exec::{find_program, run, TIMEOUT};
    const MAX_OUTPUT: usize = 4 * 1024 * 1024;
    let os = std::fs::read_to_string("/etc/os-release").map(|t| parse_os_release(&t)).unwrap_or_else(|_| parse_os_release(""));
    let list = if let Some(dpkg) = find_program("dpkg-query") {
        let out = run(&dpkg, &["-W", "--showformat=${Status}\t${binary:Package}\t${Version}\t${Maintainer}\n"], TIMEOUT, MAX_OUTPUT)?;
        parse_dpkg(&String::from_utf8_lossy(&out.stdout))
    } else if let Some(rpm) = find_program("rpm") {
        let out = run(&rpm, &["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"], TIMEOUT, MAX_OUTPUT)?;
        parse_rpm(&String::from_utf8_lossy(&out.stdout))
    } else {
        return Err("no package manager found".into());
    };
    if list.is_empty() {
        return Err("empty package list".into());
    }
    Ok(json!({ "os": os, "software": list }))
}

#[cfg(target_os = "macos")]
pub fn installed() -> Result<Value, String> {
    use crate::exec::{find_program, run, TIMEOUT};
    let profiler = find_program("system_profiler").ok_or("system_profiler not found")?;
    let out = run(&profiler, &["SPApplicationsDataType", "-json"], TIMEOUT, 8 * 1024 * 1024)?;
    if out.truncated {
        return Err("application list too large".into());
    }
    let list = parse_macos_apps(&String::from_utf8_lossy(&out.stdout));
    if list.is_empty() {
        return Err("empty application list".into());
    }
    Ok(json!({ "os": { "id": "macos", "version_id": "" }, "software": list }))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn installed() -> Result<Value, String> {
    Err("not supported on this system".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_lists_installed_packages_only() {
        let text = "install ok installed\topenssl\t3.0.13-0ubuntu3.4\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n\
                    deinstall ok config-files\told-thing\t1.0\tX <x@y>\n\
                    hold ok installed\tlibc6:amd64\t2.39-0ubuntu8\tUbuntu Developers <u@u>\n\
                    install ok installed\tno-version\t\tX\n\
                    install ok installed\topenssl\t3.0.13-0ubuntu3.4\tdup\n";
        let list = parse_dpkg(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], json!({ "name": "libc6:amd64", "version": "2.39-0ubuntu8", "publisher": "Ubuntu Developers", "kind": "dpkg" }));
        assert_eq!(list[1]["name"], "openssl");
    }

    #[test]
    fn rpm_and_os_release() {
        let list = parse_rpm("bash\t5.2.26-3.fc40\tFedora Project\ngpg-pubkey\td4082792-5b32db75\t(none)\nbroken\n");
        assert_eq!(list.len(), 2);
        assert_eq!(list[1], json!({ "name": "gpg-pubkey", "version": "d4082792-5b32db75", "publisher": "", "kind": "rpm" }));
        let os = parse_os_release("NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n");
        assert_eq!(os, json!({ "id": "debian", "version_id": "12" }));
    }

    #[test]
    fn macos_applications() {
        let text = r#"{"SPApplicationsDataType":[
            {"_name":"Safari","version":"18.1","obtained_from":"apple","path":"/Applications/Safari.app"},
            {"_name":"Firefox","version":"132.0","obtained_from":"identified_developer","signed_by":["Developer ID Application: Mozilla Corporation (43AQ936H96)","Developer ID Certification Authority"]},
            {"_name":"NoVersion","obtained_from":"unknown"}]}"#;
        let list = parse_macos_apps(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], json!({ "name": "Firefox", "version": "132.0", "publisher": "Mozilla Corporation (43AQ936H96)", "kind": "app" }));
        assert_eq!(list[1]["publisher"], "apple");
        assert!(parse_macos_apps("not json").is_empty());
    }

    #[test]
    fn the_list_is_capped() {
        let text: String = (0..MAX_ENTRIES + 10).map(|i| format!("p{i}\t1.0\tv\n")).collect();
        assert_eq!(parse_rpm(&text).len(), MAX_ENTRIES);
    }
}
