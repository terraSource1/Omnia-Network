// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! File integrity: a snapshot (path → SHA-256, size, mtime) of the chosen files and folders, and
//! the difference to the previous snapshot (added / changed / removed). Folders are walked down to
//! `MAX_DEPTH` levels (session 20a-net: a website folder such as `/var/www/` keeps its files in
//! subfolders), capped at `MAX_ENTRIES`; nothing is followed through links.

use crate::protocol::FimEntry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const SNAPSHOT_FILE: &str = "fim.snapshot.json";
/// Entries per snapshot at most.
pub const MAX_ENTRIES: usize = 20_000;
/// Folder levels walked below a watched folder at most (its own files are level 1).
pub const MAX_DEPTH: usize = 8;
/// Files larger than this are tracked by size and mtime only.
pub const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;

pub type Snapshot = BTreeMap<String, FimEntry>;

/// Watched until the server's list has been received once (it replaces them then): the same
/// paths as the server's defaults for the OS. Windows keeps the session-8 behaviour (the
/// server's list only).
pub fn default_paths() -> &'static [&'static str] {
    if cfg!(windows) {
        &[]
    } else if cfg!(target_os = "macos") {
        &["/etc/hosts", "/etc/sudoers", "/etc/sudoers.d/", "/etc/ssh/sshd_config", "/etc/pam.d/", "/Library/LaunchDaemons/", "/Library/LaunchAgents/"]
    } else {
        &[
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/",
            "/etc/ssh/sshd_config",
            "/etc/systemd/system/",
            "/etc/crontab",
            "/etc/hosts",
        ]
    }
}

/// Never hashed, whatever the server says (password hashes): size and mtime only.
pub const ALWAYS_METADATA_ONLY: [&str; 4] = ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"];

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    pub added: Vec<FimEntry>,
    pub changed: Vec<FimEntry>,
    pub removed: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

fn hash(path: &Path, size: u64) -> Option<String> {
    if size > MAX_HASH_BYTES {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn entry(path: &Path, metadata_only: &[String]) -> Option<FimEntry> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || hidden_by_sandbox(&meta) {
        return None;
    }
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    let name = path.to_string_lossy().into_owned();
    let secret = metadata_only.iter().any(|m| m.eq_ignore_ascii_case(&name)) || ALWAYS_METADATA_ONLY.contains(&name.as_str());
    Some(FimEntry { sha256: if secret { None } else { hash(path, meta.len()) }, path: name, size: meta.len(), mtime })
}

/// The current state of the watched paths.
pub fn snapshot(paths: &[PathBuf]) -> Snapshot {
    snapshot_with(paths, &[])
}

/// The empty, mode-000 file systemd puts over a path listed in `InaccessiblePaths=` (it lives on
/// /run, so its mtime is the boot time): not the real file, so it is not watched. Without this,
/// every reboot reported `/etc/shadow` as changed on a sandboxed agent.
#[cfg(unix)]
fn hidden_by_sandbox(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let reference = std::fs::metadata("/run/systemd/inaccessible/reg").ok().map(|r| (r.dev(), r.ino()));
    is_placeholder(meta, reference)
}

/// The very placeholder node (same device and inode), empty and mode 000; when the node cannot be
/// read nothing is skipped, so an empty mode-000 file is never hidden on a guess.
#[cfg(unix)]
fn is_placeholder(meta: &std::fs::Metadata, reference: Option<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.len() == 0 && meta.mode() & 0o7777 == 0 && reference == Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn hidden_by_sandbox(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Like [`snapshot`], but the files in `metadata_only` are never read (size and mtime only).
/// Paths that are not local and absolute ([`crate::config::is_local_absolute`]) are skipped.
pub fn snapshot_with(paths: &[PathBuf], metadata_only: &[String]) -> Snapshot {
    let mut out = Snapshot::new();
    for path in paths {
        if !path.to_str().is_some_and(crate::config::is_local_absolute) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else { continue };
        if meta.is_dir() {
            walk(path, 1, metadata_only, &mut out);
        } else if let Some(e) = entry(path, metadata_only) {
            out.insert(e.path.clone(), e);
        }
        if out.len() >= MAX_ENTRIES {
            break;
        }
    }
    out
}

/// The files of `dir` and, down to `MAX_DEPTH`, of its subfolders (sorted, so a cut list is the
/// same every time). A link is never followed (`symlink_metadata`: a linked folder is no folder).
fn walk(dir: &Path, depth: usize, metadata_only: &[String], out: &mut Snapshot) {
    let mut children: Vec<PathBuf> = std::fs::read_dir(dir).map(|e| e.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    children.sort();
    for child in children {
        if out.len() >= MAX_ENTRIES {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&child) else { continue };
        if meta.is_dir() {
            if depth < MAX_DEPTH {
                walk(&child, depth + 1, metadata_only, out);
            }
        } else if let Some(e) = entry(&child, metadata_only) {
            out.insert(e.path.clone(), e);
        }
    }
}

pub fn diff(before: &Snapshot, after: &Snapshot) -> Diff {
    let mut d = Diff::default();
    for (path, now) in after {
        match before.get(path) {
            None => d.added.push(now.clone()),
            Some(old) if old.sha256 != now.sha256 || old.size != now.size || (now.sha256.is_none() && old.mtime != now.mtime) => d.changed.push(now.clone()),
            Some(_) => {}
        }
    }
    d.removed = before.keys().filter(|p| !after.contains_key(*p)).cloned().collect();
    d
}

/// The stored snapshot: its entries and the watch it was taken with (see [`watch_key`]). An
/// older file (the plain entries) does not load: the next run then sends the full list once.
#[derive(Debug, Serialize, Deserialize)]
pub struct Stored {
    pub watch: String,
    pub entries: Snapshot,
}

pub fn load(dir: &Path) -> Option<Stored> {
    serde_json::from_slice(&std::fs::read(dir.join(SNAPSHOT_FILE)).ok()?).ok()
}

pub fn store(dir: &Path, stored: &Stored) -> Result<(), String> {
    let bytes = serde_json::to_vec(stored).map_err(|e| e.to_string())?;
    crate::config::write_private(&dir.join(SNAPSHOT_FILE), &bytes)
}

/// A hash of the effective watch: the watched paths, the metadata-only paths and the server's
/// baseline generation. Order does not matter.
pub fn watch_key(paths: &[String], metadata_only: &[String], generation: u64) -> String {
    let mut hasher = Sha256::new();
    for (tag, list) in [("paths", paths), ("metadata_only", metadata_only)] {
        let mut sorted: Vec<&String> = list.iter().collect();
        sorted.sort();
        hasher.update(format!("{tag}:{}\n", sorted.len()));
        for item in sorted {
            hasher.update(item.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.update(format!("generation:{generation}\n"));
    hex::encode(hasher.finalize())
}

/// Whether the full list must be sent: no stored snapshot, another watch, or another state.
pub fn needs_send(previous: Option<&Stored>, watch: &str, current: &Snapshot) -> bool {
    previous.is_none_or(|p| p.watch != watch || !diff(&p.entries, current).is_empty())
}

/// Whether `path` lies in what `watched` names: the entry itself or below it (a folder counts
/// with or without its last separator). `*` stands for one segment (the Windows user folders).
/// Windows paths compare without case, as the server compares them.
fn covers(watched: &str, path: &str) -> bool {
    let fold = |s: &str| if cfg!(windows) { s.to_lowercase() } else { s.to_string() };
    let (watched, path) = (fold(watched), fold(path));
    let watched_parts: Vec<&str> = watched.trim_end_matches(['/', '\\']).split(['/', '\\']).collect();
    let path_parts: Vec<&str> = path.split(['/', '\\']).collect();
    path_parts.len() >= watched_parts.len() && watched_parts.iter().zip(&path_parts).all(|(w, p)| *w == "*" || w == p)
}

/// The local `fim_paths` that the server's list does not cover: the server drops their reports.
pub fn uncovered(server_paths: &[String], local: &[String]) -> Vec<String> {
    local.iter().filter(|p| !server_paths.iter().any(|w| covers(w, p))).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_snapshot_reads_back_the_exact_mtimes() {
        // 1 ulp off made a metadata-only file (/etc/shadow) look changed after every reload
        let root = std::env::temp_dir().join(format!("omnia-agent-fim-mtime-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut snap = Snapshot::new();
        for (i, mtime) in [1794806037.0768497, 1794806036.848066, 1794806037.0768495, 0.1 + 0.2].into_iter().enumerate() {
            let path = format!("/etc/f{i}");
            snap.insert(path.clone(), FimEntry { path, sha256: None, size: 1, mtime });
        }
        store(&root, &Stored { watch: "w".into(), entries: snap.clone() }).unwrap();
        let back = load(&root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(back.entries, snap);
        assert!(diff(&back.entries, &snap).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn only_systemds_own_placeholder_node_is_skipped() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!("omnia-agent-fim-hidden-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let make = |name: &str| {
            let path = root.join(name);
            std::fs::write(&path, b"").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            std::fs::symlink_metadata(&path).unwrap()
        };
        let placeholder = make("shadow");
        let lookalike = make("gshadow");
        let node = Some((placeholder.dev(), placeholder.ino()));
        assert!(is_placeholder(&placeholder, node), "the placeholder node itself");
        assert!(!is_placeholder(&lookalike, node), "another empty mode-000 file stays watched");
        assert!(!is_placeholder(&placeholder, None), "no reference: nothing is skipped");
        for name in ["shadow", "gshadow"] {
            std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn changes_are_found_by_content_and_presence() {
        let root = std::env::temp_dir().join(format!("omnia-agent-fim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("startup")).unwrap();
        let hosts = root.join("hosts");
        std::fs::write(&hosts, b"127.0.0.1 localhost\n").unwrap();
        std::fs::write(root.join("startup/a.lnk"), b"a").unwrap();
        let watched = vec![hosts.clone(), root.join("startup"), root.join("missing")];
        let first = snapshot(&watched);
        assert_eq!(first.len(), 2);
        assert!(diff(&first, &first).is_empty());

        std::fs::write(&hosts, b"127.0.0.1 localhost\n10.0.0.66 bank.example\n").unwrap();
        std::fs::write(root.join("startup/evil.lnk"), b"x").unwrap();
        std::fs::remove_file(root.join("startup/a.lnk")).unwrap();
        let second = snapshot(&watched);
        let d = diff(&first, &second);
        assert_eq!(d.changed.len(), 1);
        assert!(d.changed[0].path.ends_with("hosts"));
        assert_eq!(d.added.len(), 1);
        assert!(d.added[0].path.ends_with("evil.lnk"));
        assert_eq!(d.removed.len(), 1);
        assert!(d.removed[0].ends_with("a.lnk"));

        // a website folder: files in subfolders count, down to MAX_DEPTH levels only
        let site = root.join("www");
        let mut deep = site.clone();
        for level in 1..=MAX_DEPTH + 1 {
            deep = deep.join(format!("d{level}"));
            std::fs::create_dir_all(&deep).unwrap();
            std::fs::write(deep.join("index.php"), b"<?php").unwrap();
        }
        std::fs::write(site.join("robots.txt"), b"x").unwrap();
        let web = snapshot(std::slice::from_ref(&site));
        assert_eq!(web.len(), MAX_DEPTH, "robots.txt and the index.php of levels 1..{}", MAX_DEPTH - 1);
        assert!(web.keys().any(|p| p.replace('\\', "/").ends_with("d1/d2/index.php")));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&root, site.join("loop")).unwrap();
            assert_eq!(snapshot(&[site]).len(), MAX_DEPTH, "a link is not followed");
        }

        assert!(default_paths().iter().all(|p| crate::config::is_local_absolute(p)));
        assert_eq!(default_paths().contains(&"/etc/shadow"), cfg!(target_os = "linux"));

        store(&root, &Stored { watch: "w".into(), entries: second.clone() }).unwrap();
        assert_eq!(load(&root).unwrap().entries, second);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn one_file(path: &str) -> Snapshot {
        let mut snap = Snapshot::new();
        snap.insert(path.into(), FimEntry { path: path.into(), sha256: Some("a".repeat(64)), size: 1, mtime: 1.0 });
        snap
    }

    #[test]
    fn a_new_watch_or_generation_sends_the_full_list_again() {
        let (hosts, extra) = (vec!["/etc/hosts".to_string()], vec!["/etc/hosts".to_string(), "/srv/sites/a".to_string()]);
        let key = watch_key(&hosts, &[], 0);
        assert_eq!(key, watch_key(&["/etc/hosts".to_string()], &[], 0), "the same watch gives the same key");
        assert_ne!(key, watch_key(&extra, &[], 0), "a path added on the server or locally");
        assert_ne!(key, watch_key(&hosts, &["/etc/hosts".to_string()], 0), "metadata-only changes");
        assert_ne!(key, watch_key(&hosts, &[], 1), "a reset of the baseline on the server");
        assert_eq!(watch_key(&extra, &[], 0), watch_key(&["/srv/sites/a".to_string(), "/etc/hosts".to_string()], &[], 0), "order does not matter");

        let snap = one_file("/etc/hosts");
        let stored = Stored { watch: key.clone(), entries: snap.clone() };
        assert!(!needs_send(Some(&stored), &key, &snap), "nothing changed: nothing is sent");
        assert!(needs_send(Some(&stored), &watch_key(&extra, &[], 0), &snap), "the watch changed");
        assert!(needs_send(Some(&stored), &watch_key(&hosts, &[], 1), &snap), "the baseline was reset");
        assert!(needs_send(None, &key, &snap), "the first time");
    }

    #[test]
    fn an_older_snapshot_file_sends_the_list_once() {
        // the layout of agents before the stored watch: the plain entries
        let root = std::env::temp_dir().join(format!("omnia-agent-fim-old-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let snap = one_file("/etc/hosts");
        std::fs::write(root.join(SNAPSHOT_FILE), serde_json::to_vec(&snap).unwrap()).unwrap();
        let loaded = load(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(loaded.is_none(), "an old file does not load");
        assert!(needs_send(loaded.as_ref(), &watch_key(&[], &[], 0), &snap));
    }

    #[test]
    fn local_paths_the_server_does_not_cover_are_named() {
        let server = vec!["/etc/hosts".to_string(), "/etc/sudoers.d/".to_string(), "@services".to_string()];
        let local: Vec<String> = ["/srv/sites/a", "/etc/hosts", "/etc/sudoers.d/90-x", "/etc/hostsx", "/usr/local/bin/"].iter().map(|s| s.to_string()).collect();
        assert_eq!(uncovered(&server, &local), ["/srv/sites/a", "/etc/hostsx", "/usr/local/bin/"]);
        let windows = vec![r"C:\Users\*\Startup\".to_string()];
        assert!(covers(&windows[0], r"C:\Users\bob\Startup\x.lnk"));
        assert!(!covers(&windows[0], r"C:\Users\Startup\x.lnk"));
        assert!(uncovered(&windows, &[r"C:\Users\bob\Startup\x.lnk".to_string()]).is_empty());
    }
}
