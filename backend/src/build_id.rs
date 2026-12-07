// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Build id of the running install (session 20a-ssh): `GET /api/system/version` sends it as
//! `build`, and an open page reloads when it changes (frontend/js/build_watch.js).
//!
//! It is computed once at start from file metadata only (no file is read): the binary's size and
//! mtime, and the relative path, size and mtime of every file under `WEB_DIR`. A go-live (a new
//! binary or a changed, added or removed frontend file) changes it; a plain restart does not. The
//! value is the first 16 hex digits of a SHA-256, so no path or other detail leaks out of it.

use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Files and folder depth looked at under `WEB_DIR` (the frontend has ~300 files).
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 12;
const ID_HEX_LEN: usize = 16;

/// `size:mtime_nanos`, or `-` when the file cannot be read.
fn stamp(meta: Option<std::fs::Metadata>) -> String {
    let Some(meta) = meta else { return "-".into() };
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    format!("{}:{mtime}", meta.len())
}

/// Every file under `dir` as `relative/path\0size:mtime`; links are recorded by their target, never followed.
fn walk(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path()).map(|t| t.display().to_string()).unwrap_or_default();
            out.push(format!("{name}\0link:{target}"));
        } else if meta.is_dir() {
            if depth < MAX_DEPTH {
                walk(&entry.path(), &name, depth + 1, out);
            }
        } else if meta.is_file() {
            out.push(format!("{name}\0{}", stamp(Some(meta))));
        }
    }
}

/// The build id of `binary` (the running executable) and the frontend under `web_dir`.
pub fn compute(binary: Option<&Path>, web_dir: &Path) -> String {
    let mut files = Vec::new();
    walk(web_dir, "", 0, &mut files);
    files.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(stamp(binary.and_then(|b| std::fs::metadata(b).ok())).as_bytes());
    for file in &files {
        hasher.update([0xff]);
        hasher.update(file.as_bytes());
    }
    let mut id = hex::encode(hasher.finalize());
    id.truncate(ID_HEX_LEN);
    id
}

/// The build id of this process: the running executable and `web_dir`.
pub fn of_this_process(web_dir: &Path) -> String {
    let binary = std::env::current_exe().ok();
    compute(binary.as_deref(), web_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    fn root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-build-id-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("frontend/js")).unwrap();
        std::fs::write(dir.join("frontend/index.html"), "<html></html>").unwrap();
        std::fs::write(dir.join("frontend/js/app.js"), "// app").unwrap();
        std::fs::write(dir.join("omnia_backend"), "binary").unwrap();
        dir
    }

    fn set_mtime(path: &Path, when: SystemTime) {
        std::fs::File::options().write(true).open(path).unwrap().set_modified(when).unwrap();
    }

    #[test]
    fn stable_across_reads_and_short_hex_without_paths() {
        let dir = root("stable");
        let (binary, web) = (dir.join("omnia_backend"), dir.join("frontend"));
        let first = compute(Some(&binary), &web);
        assert_eq!(first, compute(Some(&binary), &web));
        assert_eq!(first.len(), ID_HEX_LEN);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()), "{first}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changes_with_a_frontend_file_mtime_and_back() {
        let dir = root("mtime");
        let (binary, web) = (dir.join("omnia_backend"), dir.join("frontend"));
        let app = web.join("js/app.js");
        let base = SystemTime::now() - Duration::from_secs(3600);
        set_mtime(&app, base);
        let before = compute(Some(&binary), &web);
        set_mtime(&app, base + Duration::from_secs(60));
        let after = compute(Some(&binary), &web);
        assert_ne!(before, after);
        // the same files with the same times give the same id again (a restart changes nothing)
        set_mtime(&app, base);
        assert_eq!(before, compute(Some(&binary), &web));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changes_with_the_binary_and_with_added_or_removed_files() {
        let dir = root("files");
        let (binary, web) = (dir.join("omnia_backend"), dir.join("frontend"));
        let base = compute(Some(&binary), &web);
        std::fs::write(&binary, "a newer binary").unwrap();
        let new_binary = compute(Some(&binary), &web);
        assert_ne!(base, new_binary);
        std::fs::write(web.join("js/new.js"), "// new").unwrap();
        let added = compute(Some(&binary), &web);
        assert_ne!(new_binary, added);
        std::fs::remove_file(web.join("js/new.js")).unwrap();
        assert_eq!(new_binary, compute(Some(&binary), &web));
        // a missing frontend or binary still gives an id
        assert_eq!(compute(None, &dir.join("nowhere")).len(), ID_HEX_LEN);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
