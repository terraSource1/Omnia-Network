// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one file an Admin imports, `<name>.omnia-pack`: an uncompressed ustar archive holding exactly
//! two entries, `pack` (the pack file, plain or encrypted) and `pack.sig` (its detached release
//! signature), like the offline update bundle. `sign --pack` writes it; by hand,
//! `tar --format=ustar -cf acme.omnia-pack pack pack.sig` gives the same content.
//!
//! Only regular files with plain names (no folder, no `..`) are accepted; PAX, GNU long names,
//! links and devices refuse the archive (`bad_bundle`).

use super::PackError;

/// The extension of the file to import.
pub const IMPORT_SUFFIX: &str = ".omnia-pack";
pub const SIGNATURE_SUFFIX: &str = ".sig";
/// The two entries of the file to import.
pub const PACK_ENTRY: &str = "pack";
pub const SIGNATURE_ENTRY: &str = "pack.sig";
const BLOCK: usize = 512;
const MAX_NAME_CHARS: usize = 100;

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn checksum(header: &[u8]) -> u64 {
    header.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(*b) }).sum()
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_CHARS && !name.starts_with('.') && !name.contains(['/', '\\', '\0']) && !name.chars().any(char::is_control)
}

/// The regular files of a ustar archive, in order.
fn entries(bytes: &[u8]) -> Result<Vec<(String, &[u8])>, PackError> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let header = bytes.get(pos..pos + BLOCK).ok_or(PackError::BadBundle)?;
        if header.iter().all(|b| *b == 0) {
            // end of archive: the rest is padding
            return if bytes[pos..].iter().all(|b| *b == 0) { Ok(out) } else { Err(PackError::BadBundle) };
        }
        if octal(&header[148..156]) != Some(checksum(header)) || &header[257..262] != b"ustar" {
            return Err(PackError::BadBundle);
        }
        if !matches!(header[156], b'0' | 0) || header[345..500].iter().any(|b| *b != 0) {
            return Err(PackError::BadBundle);
        }
        let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end]).map_err(|_| PackError::BadBundle)?.to_string();
        if !plain_name(&name) || out.iter().any(|(n, _)| *n == name) {
            return Err(PackError::BadBundle);
        }
        let size = usize::try_from(octal(&header[124..136]).ok_or(PackError::BadBundle)?).map_err(|_| PackError::BadBundle)?;
        let start = pos + BLOCK;
        let data = bytes.get(start..start.checked_add(size).ok_or(PackError::BadBundle)?).ok_or(PackError::BadBundle)?;
        out.push((name, data));
        pos = start + size.div_ceil(BLOCK) * BLOCK;
    }
}

/// The pack bytes and its signature text from an imported archive.
pub fn unbundle(bytes: &[u8]) -> Result<(Vec<u8>, String), PackError> {
    let files = entries(bytes)?;
    if files.len() != 2 {
        return Err(PackError::BadBundle);
    }
    let pack = files.iter().find(|(n, _)| n == PACK_ENTRY).ok_or(PackError::BadBundle)?;
    let signature = files.iter().find(|(n, _)| n == SIGNATURE_ENTRY).ok_or(PackError::BadBundle)?;
    let signature = std::str::from_utf8(signature.1).map_err(|_| PackError::BadSignature)?;
    if signature.len() > crate::updates::signing::MAX_SIGNATURE_BYTES {
        return Err(PackError::BadSignature);
    }
    Ok((pack.1.to_vec(), signature.to_string()))
}

fn header_for(name: &str, size: usize) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum = format!("{:06o}\0 ", checksum(&h));
    h[148..156].copy_from_slice(sum.as_bytes());
    h
}

/// A ustar archive of `files` (name, bytes), as `unbundle` reads it.
pub fn bundle(files: &[(&str, &[u8])]) -> Result<Vec<u8>, PackError> {
    let mut out = Vec::new();
    for (name, data) in files {
        if !plain_name(name) {
            return Err(PackError::BadBundle);
        }
        out.extend_from_slice(&header_for(name, data.len()));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let tar = bundle(&[("pack", b"OMNIAPK1..."), ("pack.sig", b"c2ln")]).unwrap();
        assert_eq!(tar.len() % BLOCK, 0);
        assert_eq!(unbundle(&tar).unwrap(), (b"OMNIAPK1...".to_vec(), "c2ln".to_string()));
    }

    #[test]
    fn other_archives_are_refused() {
        let one = bundle(&[("pack", b"x")]).unwrap();
        assert_eq!(unbundle(&one).unwrap_err(), PackError::BadBundle);
        let extra = bundle(&[("pack", b"x"), ("pack.sig", b"s"), ("run.sh", b"x")]).unwrap();
        assert_eq!(unbundle(&extra).unwrap_err(), PackError::BadBundle);
        let other_sig = bundle(&[("pack", b"x"), ("other.sig", b"s")]).unwrap();
        assert_eq!(unbundle(&other_sig).unwrap_err(), PackError::BadBundle);
        assert_eq!(bundle(&[("../pack", b"x")]).unwrap_err(), PackError::BadBundle);
        // a folder entry made by hand, and a link
        let mut tar = bundle(&[("pack", b"x"), ("pack.sig", b"s")]).unwrap();
        tar[..7].copy_from_slice(b"../pack");
        let sum = format!("{:06o}\0 ", checksum(&tar[..BLOCK]));
        tar[148..156].copy_from_slice(sum.as_bytes());
        assert_eq!(unbundle(&tar).unwrap_err(), PackError::BadBundle);
        let mut link = bundle(&[("pack", b"x"), ("pack.sig", b"s")]).unwrap();
        link[156] = b'2';
        let sum = format!("{:06o}\0 ", checksum(&link[..BLOCK]));
        link[148..156].copy_from_slice(sum.as_bytes());
        assert_eq!(unbundle(&link).unwrap_err(), PackError::BadBundle);
        let mut broken = bundle(&[("pack", b"x"), ("pack.sig", b"s")]).unwrap();
        broken[0] = b'b';
        assert_eq!(unbundle(&broken).unwrap_err(), PackError::BadBundle, "checksum");
        assert_eq!(unbundle(b"OMNIAPK1 not a tar").unwrap_err(), PackError::BadBundle);
        let truncated = &bundle(&[("pack", &[7u8; 600]), ("pack.sig", b"s")]).unwrap()[..700];
        assert_eq!(unbundle(truncated).unwrap_err(), PackError::BadBundle);
    }
}
