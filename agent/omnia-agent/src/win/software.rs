// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Installed software from the registry Uninstall keys: the 64-bit and 32-bit views of HKLM
//! (kind `app`) and the loaded user hives `HKEY_USERS\<SID>` of real accounts (kind `user`: apps
//! installed per user, such as Spotify or Teams, which a SYSTEM service does not see under HKLM).
//! DisplayName, DisplayVersion, Publisher. Read only.
//!
//! Store (MSIX / AppX) apps (kind `store`, session 19b) have no Uninstall entry: their package full
//! names are the subkeys of `HKLM\...\Appx\AppxAllUserStore\Applications` (apps for every user)
//! and of each loaded user's `...\AppModel\Repository\Packages`, read from the user's classes
//! hive (`HKEY_USERS\<SID>_Classes\Local Settings\...`, the same key as
//! `HKEY_USERS\<SID>\Software\Classes\Local Settings\...`). Name and version come from the full
//! name (or a readable DisplayName), the publisher from the package; resource and framework
//! packages are skipped (`collect::store_apps`).
//!
//! Uncompiled on Linux; the pure parts (`is_user_hive`, `dedupe_software`, `store_apps`) live in
//! `collect` and are tested there.

use super::registry::Key;
use crate::collect::posture_windows::{dedupe_software, is_user_hive};
use crate::collect::store_apps;
use crate::protocol::Software;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};

const MACHINE_KEYS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
const USER_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
/// Store apps provisioned for every user.
const STORE_MACHINE_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
/// Store apps of one user, under the user's classes hive.
const STORE_USER_KEY: &str = r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
/// Entries sent at most (the server keeps the same number).
const MAX_ENTRIES: usize = 2000;
/// Entries read per Uninstall key at most, before duplicates are dropped.
const MAX_READ: usize = 4000;
/// Loaded user hives read at most.
const MAX_USERS: usize = 64;
const TEXT_MAX: usize = 200;

fn value(key: &Key, subkey: &str, name: &str) -> Option<String> {
    let text: String = key.string(subkey, name)?.chars().filter(|c| !c.is_control()).take(TEXT_MAX).collect();
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn read_key(root: HKEY, path: &str, kind: &str, out: &mut Vec<Software>) -> Result<(), String> {
    let key = Key::open(root, path).ok_or_else(|| format!("{path} not readable"))?;
    for subkey in key.subkeys(MAX_READ) {
        // entries without a display name are updates and components, not programs
        let Some(display) = value(&key, &subkey, "DisplayName") else { continue };
        out.push(Software {
            name: display,
            version: value(&key, &subkey, "DisplayVersion").unwrap_or_default(),
            publisher: value(&key, &subkey, "Publisher").unwrap_or_default(),
            kind: kind.to_string(),
        });
    }
    Ok(())
}

/// The Store apps whose package full names are the subkeys of `root\path`.
fn read_store(root: HKEY, path: &str, out: &mut Vec<Software>) {
    let Some(key) = Key::open(root, path) else { return };
    for full_name in key.subkeys(MAX_READ) {
        let display = key.string(&full_name, "DisplayName");
        let publisher = key.string(&full_name, "Publisher");
        if let Some(app) = store_apps::software(&full_name, display.as_deref(), publisher.as_deref()) {
            out.push(app);
        }
    }
}

/// SIDs of the loaded hives of real accounts (`S-1-5-21-*`, without the `_Classes` hives).
pub fn user_hives() -> Vec<String> {
    let Some(users) = Key::open(HKEY_USERS, "") else { return Vec::new() };
    users.subkeys(1024).into_iter().filter(|sid| is_user_hive(sid)).take(MAX_USERS).collect()
}

pub fn installed() -> Result<Vec<Software>, String> {
    let mut out = Vec::new();
    let mut errors = 0;
    for path in MACHINE_KEYS {
        if read_key(HKEY_LOCAL_MACHINE, path, "app", &mut out).is_err() {
            errors += 1;
        }
    }
    if errors == MACHINE_KEYS.len() {
        return Err("no Uninstall key readable".into());
    }
    // a user without per-user installs has no Uninstall key: not an error
    let users = user_hives();
    for sid in &users {
        let _ = read_key(HKEY_USERS, &format!(r"{sid}\{USER_KEY}"), "user", &mut out);
    }
    // Store apps after the Uninstall entries: the same name and version listed both ways stays once
    read_store(HKEY_LOCAL_MACHINE, STORE_MACHINE_KEY, &mut out);
    for sid in &users {
        read_store(HKEY_USERS, &format!(r"{sid}_Classes\{STORE_USER_KEY}"), &mut out);
    }
    Ok(dedupe_software(out, MAX_ENTRIES))
}
