// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Checks, hashes and (optionally) extracts an uploaded agent archive. The zip is attacker input:
//! every name, size, type and ratio is checked before a byte is written, sizes are enforced while
//! decompressing (the headers can lie), and nothing but plain files and their parent folders is
//! ever created. Symlinks, special files, absolute paths, `..`, backslashes and NUL are refused.

use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Hard limits of one archive (spec §Vault).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_compressed: u64,
    pub max_entries: usize,
    pub max_total: u64,
    pub max_ratio: u64,
    /// Entries this small are exempt from the ratio rule: a few KB of repeated text compress far
    /// better than 100:1 and cannot hurt, while the total cap still bounds every archive.
    pub ratio_exempt_below: u64,
}

pub const LIMITS: Limits = Limits {
    max_compressed: 50 * 1024 * 1024,
    max_entries: 5000,
    max_total: 200 * 1024 * 1024,
    max_ratio: 100,
    ratio_exempt_below: 1024 * 1024,
};

pub const MAX_PATH_CHARS: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;
const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const EOCD_LEN: u64 = 22;
const MAX_COMMENT: u64 = 0xFFFF;
const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;
const COPY_BUFFER: usize = 64 * 1024;

/// One file of the archive as it goes into the manifest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub exec: bool,
}

/// A refused archive: `code` is the stable error id the API returns, `detail` goes to the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveError {
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: impl Into<String>) -> ArchiveError {
    let mut detail = detail.into();
    if detail.len() > 300 {
        let mut cut = 300;
        while !detail.is_char_boundary(cut) {
            cut -= 1;
        }
        detail.truncate(cut);
    }
    ArchiveError { code, detail }
}

/// A relative path from the archive (or the manifest): UTF-8, `/`-separated, no empty, `.` or
/// `..` segment, no leading `/`, no backslash, NUL or control character, within the length caps.
pub fn check_path(path: &str) -> Result<(), ArchiveError> {
    if path.is_empty() {
        return Err(fail("archive_bad_path", "empty path"));
    }
    if path.chars().count() > MAX_PATH_CHARS {
        return Err(fail("archive_path_too_long", path));
    }
    if path.starts_with('/') {
        return Err(fail("archive_absolute_path", path));
    }
    if path.chars().any(|c| c == '\\' || c == '\0' || c.is_control()) {
        return Err(fail("archive_bad_path", path));
    }
    for segment in path.split('/') {
        match segment {
            "" | "." => return Err(fail("archive_bad_path", path)),
            ".." => return Err(fail("archive_path_traversal", path)),
            s if s.len() > MAX_SEGMENT_BYTES => return Err(fail("archive_path_too_long", path)),
            _ => {}
        }
    }
    Ok(())
}

fn u16_at(bytes: &[u8], at: usize) -> u64 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]]) as u64
}

fn u32_at(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as u64
}

/// The entry count the end-of-central-directory record declares (zip64 included), read before
/// the zip library parses the central directory: a 50 MB archive of empty entries would
/// otherwise cost hundreds of MB of RAM to refuse.
fn declared_entries<R: Read + Seek>(reader: &mut R, len: u64) -> Result<u64, ArchiveError> {
    let not_zip = || fail("archive_not_zip", "no end of central directory");
    if len < EOCD_LEN {
        return Err(not_zip());
    }
    let tail_len = len.min(EOCD_LEN + MAX_COMMENT + 20);
    let start = len - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    reader.seek(SeekFrom::Start(start)).and_then(|_| reader.read_exact(&mut tail)).map_err(|_| not_zip())?;
    let eocd = (0..=tail.len() - EOCD_LEN as usize).rev().find(|&i| u32_at(&tail, i) == EOCD_SIG as u64).ok_or_else(not_zip)?;
    let mut count = u16_at(&tail, eocd + 10);
    // a zip64 locator sits right before the classic record
    if eocd >= 20 && u32_at(&tail, eocd - 20) == ZIP64_LOCATOR_SIG as u64 {
        let record_at = u64::from_le_bytes(tail[eocd - 20 + 8..eocd - 20 + 16].try_into().expect("8 bytes"));
        let mut record = [0u8; 40];
        if record_at >= len {
            return Err(not_zip());
        }
        reader.seek(SeekFrom::Start(record_at)).and_then(|_| reader.read_exact(&mut record)).map_err(|_| not_zip())?;
        if u32_at(&record, 0) != ZIP64_EOCD_SIG as u64 {
            return Err(not_zip());
        }
        count = u64::from_le_bytes(record[32..40].try_into().expect("8 bytes"));
    }
    reader.seek(SeekFrom::Start(0)).map_err(|_| not_zip())?;
    Ok(count)
}

struct Planned {
    index: usize,
    path: String,
    size: u64,
    exec: bool,
}

/// Every entry of the archive, checked; `dest` (an existing, empty folder) receives the files.
/// Returns the files sorted by path, with their SHA-256 computed from the bytes actually read.
pub fn scan<R: Read + Seek>(mut reader: R, len: u64, limits: &Limits, dest: Option<&Path>) -> Result<Vec<FileEntry>, ArchiveError> {
    if len > limits.max_compressed {
        return Err(fail("archive_too_large", format!("{len} bytes")));
    }
    let declared = declared_entries(&mut reader, len)?;
    if declared > limits.max_entries as u64 {
        return Err(fail("archive_too_many_entries", format!("{declared} entries")));
    }
    let mut zip = zip::ZipArchive::new(reader).map_err(|e| fail("archive_not_zip", e.to_string()))?;
    if zip.offset() != 0 {
        return Err(fail("archive_not_zip", "data before the archive"));
    }
    if zip.len() as u64 != declared {
        // the library keeps one entry per name: fewer entries than declared means a repeated name
        return Err(fail("archive_duplicate_path", format!("{declared} entries declared, {} distinct names", zip.len())));
    }
    if zip.is_empty() {
        return Err(fail("archive_empty", "no entries"));
    }
    let plan = plan_entries(&mut zip, limits)?;
    let mut total = 0u64;
    let mut files = Vec::with_capacity(plan.len());
    for item in plan {
        let mut entry = zip.by_index(item.index).map_err(|e| fail("archive_not_zip", e.to_string()))?;
        let mut out = match dest {
            Some(dir) => Some(create_file(dir, &item.path)?),
            None => None,
        };
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; COPY_BUFFER];
        let mut written = 0u64;
        loop {
            let n = entry.read(&mut buffer).map_err(|e| fail("archive_corrupt", format!("{}: {e}", item.path)))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            total += n as u64;
            if written > item.size {
                return Err(fail("archive_size_mismatch", item.path));
            }
            if total > limits.max_total {
                return Err(fail("archive_too_big_uncompressed", format!("over {} bytes", limits.max_total)));
            }
            hasher.update(&buffer[..n]);
            if let Some(file) = out.as_mut() {
                file.write_all(&buffer[..n]).map_err(|e| fail("vault_write_failed", format!("{}: {e}", item.path)))?;
            }
        }
        if written != item.size {
            return Err(fail("archive_size_mismatch", item.path));
        }
        if let Some(file) = out {
            file.sync_all().map_err(|e| fail("vault_write_failed", format!("{}: {e}", item.path)))?;
        }
        files.push(FileEntry { path: item.path, sha256: hex::encode(hasher.finalize()), size: written, exec: item.exec });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// First pass, metadata only: names, types, sizes and ratios of every entry.
fn plan_entries<R: Read + Seek>(zip: &mut zip::ZipArchive<R>, limits: &Limits) -> Result<Vec<Planned>, ArchiveError> {
    let mut plan = Vec::new();
    let mut seen = HashSet::new();
    let mut dirs = HashSet::new();
    let mut declared_total = 0u64;
    for index in 0..zip.len() {
        let entry = zip.by_index_raw(index).map_err(|e| fail("archive_not_zip", e.to_string()))?;
        let raw = std::str::from_utf8(entry.name_raw()).map_err(|_| fail("archive_bad_path", "name is not UTF-8"))?.to_string();
        if entry.encrypted() {
            return Err(fail("archive_encrypted", raw));
        }
        let mode = entry.unix_mode().unwrap_or(0);
        let kind = mode & S_IFMT;
        if kind == S_IFLNK {
            return Err(fail("archive_symlink", raw));
        }
        let is_dir = raw.ends_with('/');
        // only plain files and folders; a folder mode on a file name (or the reverse) is refused too
        let plain = match kind {
            0 => true,
            S_IFREG => !is_dir,
            S_IFDIR => is_dir,
            _ => false,
        };
        if !plain {
            return Err(fail("archive_special_file", raw));
        }
        let path = if is_dir { raw.strip_suffix('/').unwrap_or(&raw).to_string() } else { raw.clone() };
        check_path(&path)?;
        if !seen.insert(path.clone()) {
            return Err(fail("archive_duplicate_path", path));
        }
        if is_dir {
            if entry.size() != 0 {
                return Err(fail("archive_special_file", raw));
            }
            dirs.insert(path);
            continue;
        }
        let size = entry.size();
        declared_total = declared_total.saturating_add(size);
        if declared_total > limits.max_total {
            return Err(fail("archive_too_big_uncompressed", format!("over {} bytes", limits.max_total)));
        }
        if size >= limits.ratio_exempt_below && size > entry.compressed_size().saturating_mul(limits.max_ratio) {
            return Err(fail("archive_bomb_ratio", path));
        }
        plan.push(Planned { index, path, size, exec: mode & 0o111 != 0 });
    }
    // a name used both as a file and as a folder ("a" and "a/b") cannot be extracted
    let files: HashSet<&str> = plan.iter().map(|p| p.path.as_str()).collect();
    for name in plan.iter().map(|p| p.path.as_str()).chain(dirs.iter().map(String::as_str)) {
        let mut prefix = name;
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if files.contains(parent) {
                return Err(fail("archive_duplicate_path", parent));
            }
            prefix = parent;
        }
    }
    if plan.is_empty() {
        return Err(fail("archive_empty", "no files"));
    }
    Ok(plan)
}

/// A new file under `dir` (owner-only while it is written). Parent folders are created as
/// needed: the destination is a fresh folder of ours where no symlink was ever created.
fn create_file(dir: &Path, path: &str) -> Result<std::fs::File, ArchiveError> {
    let target = dir.join(path);
    if let Some(parent) = target.parent() {
        create_dirs(parent).map_err(|e| fail("vault_write_failed", format!("{path}: {e}")))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(&target).map_err(|e| fail("vault_write_failed", format!("{path}: {e}")))
}

fn create_dirs(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)
}

/// The folder tree under `root` made read-only: files 0444 (0555 when executable), folders 0555.
pub fn seal_tree(root: &Path, files: &[FileEntry]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut dirs: Vec<(usize, &str)> = Vec::new();
        for file in files {
            let mode = if file.exec { 0o555 } else { 0o444 };
            std::fs::set_permissions(root.join(&file.path), std::fs::Permissions::from_mode(mode))?;
            let mut prefix = file.path.as_str();
            while let Some((parent, _)) = prefix.rsplit_once('/') {
                dirs.push((parent.matches('/').count(), parent));
                prefix = parent;
            }
        }
        // each folder once (a file only needs its own mode, so the order does not matter)
        dirs.sort_by(|a, b| b.cmp(a));
        dirs.dedup();
        for (_, dir) in dirs {
            std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(0o555))?;
        }
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))?;
    }
    #[cfg(not(unix))]
    let _ = (root, files);
    Ok(())
}

/// Removes a tree this module made read-only (folders are made writable first). Symlinks are
/// removed, never followed.
pub fn remove_tree(root: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_dir() => return std::fs::remove_file(root),
        Ok(_) => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    stack.push(entry.path());
                }
            }
        }
    }
    std::fs::remove_dir_all(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;

    fn build(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, mode) in entries {
            let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).unix_permissions(*mode);
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn replace_all(bytes: &mut [u8], from: &[u8], to: &[u8]) {
        assert_eq!(from.len(), to.len());
        let mut i = 0;
        while i + from.len() <= bytes.len() {
            if &bytes[i..i + from.len()] == from {
                bytes[i..i + from.len()].copy_from_slice(to);
                i += from.len();
            } else {
                i += 1;
            }
        }
    }

    fn check(bytes: &[u8], limits: &Limits) -> Result<Vec<FileEntry>, &'static str> {
        scan(Cursor::new(bytes), bytes.len() as u64, limits, None).map_err(|e| e.code)
    }

    #[test]
    fn paths_are_checked() {
        for good in ["main.py", "pkg/mod.py", "a b/ü.txt", ".env.example"] {
            assert!(check_path(good).is_ok(), "{good}");
        }
        let cases = [
            ("", "archive_bad_path"),
            ("/etc/passwd", "archive_absolute_path"),
            ("../evil", "archive_path_traversal"),
            ("a/../../b", "archive_path_traversal"),
            ("a\\b", "archive_bad_path"),
            ("a\0b", "archive_bad_path"),
            ("a//b", "archive_bad_path"),
            ("./a", "archive_bad_path"),
            ("a\nb", "archive_bad_path"),
        ];
        for (path, code) in cases {
            assert_eq!(check_path(path).map_err(|e| e.code), Err(code), "{path:?}");
        }
        assert_eq!(check_path(&"a/".repeat(600)).map_err(|e| e.code), Err("archive_path_too_long"));
        assert_eq!(check_path(&"x".repeat(256)).map_err(|e| e.code), Err("archive_path_too_long"));
        assert!(check_path(&"x".repeat(255)).is_ok());
    }

    #[test]
    fn a_clean_archive_is_hashed_and_extracted() {
        let bytes = build(&[("run.sh", b"#!/bin/sh\necho hi\n", 0o755), ("lib/a.py", b"print(1)\n", 0o644)]);
        let files = check(&bytes, &LIMITS).unwrap();
        assert_eq!(files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["lib/a.py", "run.sh"]);
        assert!(files[1].exec && !files[0].exec);
        assert_eq!(files[0].sha256, hex::encode(Sha256::digest(b"print(1)\n")));
        let dir = std::env::temp_dir().join(format!("omnia-shield-archive-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let extracted = scan(Cursor::new(&bytes), bytes.len() as u64, &LIMITS, Some(&dir)).unwrap();
        assert_eq!(extracted, files);
        assert_eq!(std::fs::read(dir.join("lib/a.py")).unwrap(), b"print(1)\n");
        seal_tree(&dir, &files).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("run.sh")).unwrap().permissions().mode() & 0o777, 0o555);
            assert_eq!(std::fs::metadata(dir.join("lib/a.py")).unwrap().permissions().mode() & 0o777, 0o444);
            assert_eq!(std::fs::metadata(dir.join("lib")).unwrap().permissions().mode() & 0o777, 0o555);
        }
        remove_tree(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn hostile_archives_are_refused() {
        let mut slip = build(&[("xx/evil", b"x", 0o644)]);
        replace_all(&mut slip, b"xx/evil", b"../evil");
        assert_eq!(check(&slip, &LIMITS), Err("archive_path_traversal"));

        let mut absolute = build(&[("xetc/passwd", b"x", 0o644)]);
        replace_all(&mut absolute, b"xetc/passwd", b"/etc/passwd");
        assert_eq!(check(&absolute, &LIMITS), Err("archive_absolute_path"));

        let mut duplicate = build(&[("a.txt", b"1", 0o644), ("b.txt", b"2", 0o644)]);
        replace_all(&mut duplicate, b"b.txt", b"a.txt");
        assert_eq!(check(&duplicate, &LIMITS), Err("archive_duplicate_path"));

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer.add_symlink("link", "/etc/passwd", SimpleFileOptions::default()).unwrap();
        let symlink = writer.finish().unwrap().into_inner();
        assert_eq!(check(&symlink, &LIMITS), Err("archive_symlink"));

        // the writer always marks entries as regular files: patch the mode in the central directory
        let mut fifo = build(&[("pipe", b"", 0o644)]);
        replace_all(&mut fifo, &(0o100_644u32 << 16).to_le_bytes(), &(0o010_644u32 << 16).to_le_bytes());
        assert_eq!(check(&fifo, &LIMITS), Err("archive_special_file"));

        let clash = build(&[("a", b"1", 0o644), ("a/b", b"2", 0o644)]);
        assert_eq!(check(&clash, &LIMITS), Err("archive_duplicate_path"));

        let bomb = build(&[("zeros.bin", &vec![0u8; 8 * 1024 * 1024], 0o644)]);
        assert_eq!(check(&bomb, &LIMITS), Err("archive_bomb_ratio"));

        assert_eq!(check(b"this is not a zip file at all", &LIMITS), Err("archive_not_zip"));
        assert_eq!(check(&build(&[]), &LIMITS), Err("archive_empty"));
    }

    #[test]
    fn size_and_count_limits_hold() {
        let small = Limits { max_compressed: 1 << 20, max_entries: 3, max_total: 1000, max_ratio: 100, ratio_exempt_below: 1 << 20 };
        let four = build(&[("a", b"1", 0o644), ("b", b"2", 0o644), ("c", b"3", 0o644), ("d", b"4", 0o644)]);
        assert_eq!(check(&four, &small), Err("archive_too_many_entries"));
        let big = build(&[("a", &[7u8; 600], 0o644), ("b", &[8u8; 600], 0o644)]);
        assert_eq!(check(&big, &small), Err("archive_too_big_uncompressed"));
        let tiny = Limits { max_compressed: 100, ..small };
        assert_eq!(check(&big, &tiny), Err("archive_too_large"));
        // a header that lies about the size is caught while decompressing
        let mut liar = build(&[("a", &[7u8; 600], 0o644)]);
        let declared = 600u32.to_le_bytes();
        let smaller = 10u32.to_le_bytes();
        replace_all(&mut liar, &declared, &smaller);
        assert!(check(&liar, &LIMITS).is_err());
    }
}
