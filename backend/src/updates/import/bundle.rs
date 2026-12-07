// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reading an offline bundle `omnia-update-<version>-<platform>.tar` (built by
//! `backend/tools/release/offline_bundle.py`, docs/RELEASING.md): an uncompressed ustar archive of
//! exactly `omnia-manifest.json`, `omnia-manifest.json.sig` and one package `omnia-*.zip`.
//!
//! The archive is read from the uploaded file on disk, header by header; only the two small files
//! are read into memory (capped), the package is only located. Anything else refuses the whole
//! bundle: a header with a wrong checksum or magic, a type other than a regular file, a name with a
//! `/` (so no `../` and no folders), a name given twice, a missing or extra entry, a size in base-256,
//! data past the end of the file, or anything but zero bytes after the end-of-archive block.

use super::super::manifest::{MANIFEST_FILE, MAX_MANIFEST_BYTES, SIGNATURE_SUFFIX};
use super::super::signing::MAX_SIGNATURE_BYTES;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const BLOCK: u64 = 512;
const NAME_LEN: usize = 100;

/// The bundle is not one: `bad_bundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadBundle;

impl From<std::io::Error> for BadBundle {
    fn from(_: std::io::Error) -> Self {
        BadBundle
    }
}

/// What a well-formed bundle holds. Nothing in it is trusted before the signature verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
    pub package_name: String,
    pub package_offset: u64,
    pub package_size: u64,
}

/// Octal number of a header field (NUL or space terminated); base-256 and other bytes are refused.
fn octal(field: &[u8]) -> Option<u64> {
    let text: Vec<u8> = field.iter().copied().take_while(|b| *b != 0).collect();
    let digits = std::str::from_utf8(&text).ok()?.trim_matches(' ');
    if digits.is_empty() || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u64::from_str_radix(digits, 8).ok()
}

fn checksum_ok(header: &[u8; BLOCK as usize]) -> bool {
    let Some(stored) = octal(&header[148..156]) else { return false };
    let sum: u64 = header.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(*b) }).sum();
    sum == stored
}

/// A flat file name: no folder, no `..`, nothing that is not plain ASCII.
fn plain_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// The shape of a package name before the manifest says which one it must be.
pub fn package_name_ok(name: &str) -> bool {
    plain_name(name) && name.starts_with("omnia-") && name.ends_with(".zip")
}

/// (name, size) of a regular-file header.
fn parse_header(header: &[u8; BLOCK as usize]) -> Result<(String, u64), BadBundle> {
    if !checksum_ok(header) || &header[257..262] != b"ustar" || !matches!(header[156], b'0' | 0) {
        return Err(BadBundle);
    }
    // the ustar prefix (a folder in front of the name) is never used by a bundle
    if header[345] != 0 {
        return Err(BadBundle);
    }
    let raw: Vec<u8> = header[..NAME_LEN].iter().copied().take_while(|b| *b != 0).collect();
    let name = String::from_utf8(raw).map_err(|_| BadBundle)?;
    if !plain_name(&name) {
        return Err(BadBundle);
    }
    let size = octal(&header[124..136]).ok_or(BadBundle)?;
    Ok((name, size))
}

fn read_small(file: &mut std::fs::File, size: u64, cap: usize) -> Result<Vec<u8>, BadBundle> {
    if size > cap as u64 {
        return Err(BadBundle);
    }
    let mut data = vec![0u8; size as usize];
    file.read_exact(&mut data)?;
    Ok(data)
}

fn rest_is_zero(file: &mut std::fs::File) -> Result<bool, BadBundle> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(true);
        }
        if buffer[..read].iter().any(|b| *b != 0) {
            return Ok(false);
        }
    }
}

/// Walks the archive at `path` and checks its structure.
pub fn read(path: &Path) -> Result<Bundle, BadBundle> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let signature_name = format!("{MANIFEST_FILE}{SIGNATURE_SUFFIX}");
    let (mut manifest, mut signature, mut package) = (None, None, None);
    let mut pos: u64 = 0;
    let mut header = [0u8; BLOCK as usize];
    loop {
        if pos + BLOCK > len {
            return Err(BadBundle);
        }
        file.read_exact(&mut header)?;
        pos += BLOCK;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let (name, size) = parse_header(&header)?;
        let next = size.div_ceil(BLOCK).checked_mul(BLOCK).and_then(|padded| pos.checked_add(padded)).ok_or(BadBundle)?;
        if next > len {
            return Err(BadBundle);
        }
        if name == MANIFEST_FILE && manifest.is_none() {
            manifest = Some(read_small(&mut file, size, MAX_MANIFEST_BYTES)?);
        } else if name == signature_name && signature.is_none() {
            signature = Some(read_small(&mut file, size, MAX_SIGNATURE_BYTES)?);
        } else if package.is_none() && package_name_ok(&name) && size > 0 {
            package = Some((name, pos, size));
        } else {
            return Err(BadBundle);
        }
        file.seek(SeekFrom::Start(next))?;
        pos = next;
    }
    // the end of the archive is two zero blocks, then only zero padding
    if pos + BLOCK > len || !rest_is_zero(&mut file)? {
        return Err(BadBundle);
    }
    let (Some(manifest), Some(signature), Some((package_name, package_offset, package_size))) = (manifest, signature, package) else {
        return Err(BadBundle);
    };
    Ok(Bundle { manifest, signature, package_name, package_offset, package_size })
}

/// Copies the package out of the archive into `dest` (created new).
pub fn copy_package(path: &Path, bundle: &Bundle, dest: &Path) -> std::io::Result<()> {
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(bundle.package_offset))?;
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(dest)?;
    let copied = std::io::copy(&mut file.take(bundle.package_size), &mut out)?;
    if copied != bundle.package_size {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short package"));
    }
    out.flush()?;
    out.sync_all()
}

/// Test fixtures: a ustar archive of `entries`, as the release tool writes it (test helper).
#[doc(hidden)]
pub fn write_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut header = [0u8; BLOCK as usize];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(BLOCK as usize) * BLOCK as usize, 0);
    }
    out.resize(out.len() + 2 * BLOCK as usize, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-bundle-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.tar");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn good() -> Vec<(&'static str, &'static [u8])> {
        vec![("omnia-manifest.json", b"{}"), ("omnia-manifest.json.sig", b"c2ln"), ("omnia-1.0.0-linux-x86_64.zip", b"PK-package")]
    }

    #[test]
    fn reads_a_good_bundle_and_copies_the_package() {
        let path = temp("good", &write_tar(&good()));
        let bundle = read(&path).unwrap();
        assert_eq!((bundle.manifest.as_slice(), bundle.signature.as_slice()), (&b"{}"[..], &b"c2ln"[..]));
        assert_eq!(bundle.package_name, "omnia-1.0.0-linux-x86_64.zip");
        let dest = path.with_file_name("p.zip");
        copy_package(&path, &bundle, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"PK-package");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn refuses_what_is_not_exactly_a_bundle() {
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut extra = good();
        extra.push(("README.txt", b"x"));
        cases.push(("extra", write_tar(&extra)));
        cases.push(("missing", write_tar(&good()[..2])));
        let mut twice = good();
        twice.push(("omnia-manifest.json", b"{}"));
        cases.push(("twice", write_tar(&twice)));
        let mut traversal = good();
        traversal[2].0 = "../omnia-1.0.0-linux-x86_64.zip";
        cases.push(("traversal", write_tar(&traversal)));
        let mut folder = good();
        folder[2].0 = "x/omnia-1.0.0-linux-x86_64.zip";
        cases.push(("folder", write_tar(&folder)));
        cases.push(("not-a-tar", b"PK\x03\x04 a zip, not a tar".repeat(100)));
        let full = write_tar(&good());
        cases.push(("truncated", full[..full.len() - 2048].to_vec()));
        let mut tail = full.clone();
        tail.extend_from_slice(b"hidden");
        cases.push(("trailing", tail));
        let mut sum = full.clone();
        sum[0] = b'X';
        cases.push(("checksum", sum));
        let mut link = full.clone();
        link[156] = b'2';
        cases.push(("symlink", link));
        cases.push(("empty", Vec::new()));
        for (name, bytes) in cases {
            assert_eq!(read(&temp(name, &bytes)), Err(BadBundle), "{name}");
        }
    }

    #[test]
    fn names_and_numbers() {
        assert!(package_name_ok("omnia-1.2.0-beta.1-linux-x86_64.zip"));
        assert!(!package_name_ok("omnia-1.2.0.tar") && !package_name_ok("evil.zip") && !package_name_ok("omnia-a b.zip"));
        assert_eq!(octal(b"00000000012\0"), Some(10));
        assert_eq!(octal(b"\x80\0\0\0\0\0\0\0\0\0\0\x0a"), None);
        assert_eq!(octal(b"      \0"), None);
    }
}
