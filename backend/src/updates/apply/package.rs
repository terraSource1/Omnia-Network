// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Unpacking a verified app package (a zip of `manifest::PAYLOAD_PATHS`) into a fresh staging
//! folder. Even a signed package is unpacked defensively: only payload entries, no `..`, no
//! absolute or drive paths, no symlinks or special files, no entry written twice, and a cap on the
//! entries and on the bytes actually unpacked (header sizes are not trusted).

use super::super::manifest::{BINARY_NAME, PAYLOAD_PATHS};
use super::super::UpdateError;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Total unpacked size of a package.
pub const MAX_UNPACKED_BYTES: u64 = 1024 * 1024 * 1024;
/// Entries in a package (the frontend has a few hundred files).
pub const MAX_ENTRIES: usize = 20_000;
const MAX_NAME_BYTES: usize = 512;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

/// What a zip entry name may be: `Some(relative path)` when it is a payload path, inside a payload
/// folder, or one of the folders leading to a payload path (folder entries only).
pub fn allowed_entry(name: &str, is_dir: bool) -> Option<PathBuf> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.starts_with('/') || name.contains(['\\', ':', '\0']) {
        return None;
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() || (!is_dir && name.ends_with('/')) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.chars().any(char::is_control)) {
        return None;
    }
    let inside_payload = PAYLOAD_PATHS.iter().any(|p| match p.strip_suffix('/') {
        Some(dir) => trimmed == dir || trimmed.starts_with(&format!("{dir}/")),
        None => trimmed == *p && !is_dir,
    });
    let leading_folder = is_dir && PAYLOAD_PATHS.iter().any(|p| p.starts_with(&format!("{trimmed}/")));
    (inside_payload || leading_folder).then(|| parts.iter().collect())
}

fn bad(_: impl std::fmt::Debug) -> UpdateError {
    UpdateError::BadAnswer
}

/// Unpacks `zip_path` into `dest` (which must not exist yet). On error the caller removes `dest`.
pub fn extract(zip_path: &Path, dest: &Path) -> Result<(), UpdateError> {
    extract_capped(zip_path, dest, MAX_UNPACKED_BYTES)
}

fn extract_capped(zip_path: &Path, dest: &Path, max_unpacked: u64) -> Result<(), UpdateError> {
    let file = std::fs::File::open(zip_path).map_err(bad)?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file)).map_err(bad)?;
    if zip.len() > MAX_ENTRIES {
        return Err(UpdateError::TooLarge);
    }
    std::fs::create_dir(dest).map_err(|_| UpdateError::DiskFull)?;
    let mut total: u64 = 0;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(bad)?;
        let mode = entry.unix_mode().unwrap_or(0) & S_IFMT;
        if entry.is_symlink() || !(mode == 0 || mode == S_IFREG || mode == S_IFDIR) {
            return Err(UpdateError::BadAnswer);
        }
        let is_dir = entry.is_dir();
        if is_dir != (mode == S_IFDIR) && mode != 0 {
            return Err(UpdateError::BadAnswer);
        }
        let relative = allowed_entry(entry.name(), is_dir).ok_or(UpdateError::BadAnswer)?;
        let target = dest.join(&relative);
        if is_dir {
            std::fs::create_dir_all(&target).map_err(|_| UpdateError::DiskFull)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|_| UpdateError::DiskFull)?;
        }
        // create_new: an entry written twice (or over a folder) is refused
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&target).map_err(|_| UpdateError::BadAnswer)?;
        let allowance = max_unpacked - total;
        let mut limited = (&mut entry).take(allowance + 1);
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = limited.read(&mut buffer).map_err(bad)?;
            if read == 0 {
                break;
            }
            total += read as u64;
            if total > max_unpacked {
                return Err(UpdateError::TooLarge);
            }
            out.write_all(&buffer[..read]).map_err(|_| UpdateError::DiskFull)?;
        }
        out.sync_all().map_err(|_| UpdateError::DiskFull)?;
    }
    let binary = dest.join(BINARY_NAME);
    if !binary.is_file() {
        return Err(UpdateError::BadAnswer);
    }
    make_executable(&binary)
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), UpdateError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|_| UpdateError::DiskFull)
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), UpdateError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-package-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn zip_of(dir: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
        let path = dir.join("p.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (name, data) in entries {
            if name.ends_with('/') {
                zip.add_directory(*name, SimpleFileOptions::default()).unwrap();
            } else {
                zip.start_file(*name, SimpleFileOptions::default()).unwrap();
                zip.write_all(data).unwrap();
            }
        }
        zip.finish().unwrap();
        path
    }

    #[test]
    fn entry_names() {
        assert!(allowed_entry(BINARY_NAME, false).is_some());
        assert!(allowed_entry("frontend/index.html", false).is_some());
        assert!(allowed_entry("frontend/", true).is_some());
        assert!(allowed_entry("backend/", true).is_some());
        assert!(allowed_entry("backend/deploy/config/", true).is_some());
        assert!(allowed_entry("backend/rules/yara/omnia/a.yar", false).is_some());
        assert!(allowed_entry("backend/tools/omnia_server_agent.py", false).is_some());
        for bad in [
            "backend/",
            "../omnia_backend_rust",
            "/etc/passwd",
            "frontend/../../x",
            "frontend/./x",
            "frontend//x",
            "C:/x",
            "frontend\\x",
            "data/omnia_database.db",
            ".env",
            "backend/tools/other.py",
            "frontendx/a",
            "",
        ] {
            assert!(allowed_entry(bad, false).is_none(), "{bad}");
        }
        assert!(allowed_entry(&format!("{BINARY_NAME}/"), true).is_none());
        assert!(allowed_entry("frontend/", false).is_none());
    }

    #[test]
    fn unpacks_a_good_package() {
        let dir = temp("good");
        let zip = zip_of(&dir, &[(BINARY_NAME, b"bin"), ("frontend/", b""), ("frontend/index.html", b"<html>"), ("backend/rules/yara/a.yar", b"rule a {}")]);
        let dest = dir.join("out");
        extract(&zip, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("frontend/index.html")).unwrap(), b"<html>");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dest.join(BINARY_NAME)).unwrap().permissions().mode() & 0o777, 0o755);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_bad_packages() {
        let dir = temp("bad");
        for (i, entries) in [
            vec![(BINARY_NAME, &b"bin"[..]), ("../evil", &b"x"[..])],
            vec![(BINARY_NAME, &b"bin"[..]), (".env", &b"x"[..])],
            vec![("frontend/index.html", &b"x"[..])],
        ]
        .into_iter()
        .enumerate()
        {
            let zip = zip_of(&dir, &entries);
            let dest = dir.join(format!("out{i}"));
            assert_eq!(extract(&zip, &dest), Err(UpdateError::BadAnswer), "{entries:?}");
        }
        // a symlink entry
        let path = dir.join("link.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        zip.start_file(BINARY_NAME, SimpleFileOptions::default()).unwrap();
        zip.write_all(b"bin").unwrap();
        zip.add_symlink("frontend/link", "/etc/passwd", SimpleFileOptions::default()).unwrap();
        zip.finish().unwrap();
        assert_eq!(extract(&path, &dir.join("outlink")), Err(UpdateError::BadAnswer));
        // more unpacked bytes than allowed (header sizes are not trusted, the bytes are counted)
        let zip = zip_of(&dir, &[(BINARY_NAME, &[0u8; 4096][..])]);
        assert_eq!(extract_capped(&zip, &dir.join("outbig"), 1000), Err(UpdateError::TooLarge));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
