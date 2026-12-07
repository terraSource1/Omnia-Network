// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A strict reader of the plain (uncompressed) USTAR files of the offline imports (session 19g),
//! read from disk as a stream. Only regular files with a plain name are accepted: no folders, links,
//! long-name or PAX extension headers, no `/`, no `..`, no hidden names, each name once. The end is
//! the usual zero blocks (Python's `tarfile` pads to 10 KiB); anything else after them is refused.

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};

const BLOCK: u64 = 512;
/// Zero padding accepted after the last entry (two end blocks plus the 10 KiB record padding).
const MAX_END_PADDING: u64 = 20 * 1024;
const MAX_NAME_BYTES: usize = 100;

/// One regular file of the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    /// Where its data starts in the archive.
    pub offset: u64,
}

/// Why an archive was refused (all reported as `bad_bundle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarError {
    /// Not a USTAR archive, a broken header, a cut file or bytes after the end.
    Format,
    /// An entry that is not a regular file with a plain name, or a name seen twice.
    Entry,
    /// More entries than allowed.
    TooMany,
    Io,
}

/// A plain file name: ASCII letters, digits, `.`, `_`, `-`, not starting with a dot.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let digits = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if digits.is_empty() || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u64::from_str_radix(digits, 8).ok()
}

fn checksum_ok(header: &[u8; 512]) -> bool {
    let stored = octal(&header[148..156]);
    let sum: u64 = header.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(*b) }).sum();
    stored == Some(sum)
}

fn text_field(field: &[u8]) -> Option<String> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    if field[end..].iter().any(|b| *b != 0) {
        return None;
    }
    String::from_utf8(field[..end].to_vec()).ok()
}

/// Every entry of the archive `reader` (`len` bytes), checked; at most `max_entries`.
pub fn entries<R: Read + Seek>(reader: &mut R, len: u64, max_entries: usize) -> Result<Vec<Entry>, TarError> {
    let mut out: Vec<Entry> = Vec::new();
    let mut names = BTreeSet::new();
    let mut pos: u64 = 0;
    loop {
        if pos + BLOCK > len {
            return Err(TarError::Format);
        }
        reader.seek(SeekFrom::Start(pos)).map_err(|_| TarError::Io)?;
        let mut header = [0u8; 512];
        reader.read_exact(&mut header).map_err(|_| TarError::Io)?;
        if header.iter().all(|b| *b == 0) {
            return end_padding(reader, pos, len).map(|()| out);
        }
        if !checksum_ok(&header) || &header[257..262] != b"ustar" {
            return Err(TarError::Format);
        }
        if !(header[156] == b'0' || header[156] == 0) {
            return Err(TarError::Entry);
        }
        let name = text_field(&header[..100]).ok_or(TarError::Entry)?;
        let prefix = text_field(&header[345..500]).ok_or(TarError::Entry)?;
        if !prefix.is_empty() || !plain_name(&name) || !names.insert(name.clone()) {
            return Err(TarError::Entry);
        }
        if out.len() >= max_entries {
            return Err(TarError::TooMany);
        }
        let size = octal(&header[124..136]).ok_or(TarError::Format)?;
        let offset = pos + BLOCK;
        let padded = size.div_ceil(BLOCK).checked_mul(BLOCK).ok_or(TarError::Format)?;
        if offset.checked_add(padded).map_or(true, |end| end > len) {
            return Err(TarError::Format);
        }
        out.push(Entry { name, size, offset });
        pos = offset + padded;
    }
}

/// From the first zero block to the end: zeros only, at least two blocks, not too many.
fn end_padding<R: Read + Seek>(reader: &mut R, pos: u64, len: u64) -> Result<(), TarError> {
    let rest = len - pos;
    if rest < 2 * BLOCK || rest > MAX_END_PADDING {
        return Err(TarError::Format);
    }
    reader.seek(SeekFrom::Start(pos)).map_err(|_| TarError::Io)?;
    let mut buf = Vec::with_capacity(rest as usize);
    reader.take(rest).read_to_end(&mut buf).map_err(|_| TarError::Io)?;
    if buf.len() as u64 != rest || buf.iter().any(|b| *b != 0) {
        return Err(TarError::Format);
    }
    Ok(())
}

/// Copies the data of `entry` to `out`.
pub fn copy_entry<R: Read + Seek, W: std::io::Write>(reader: &mut R, entry: &Entry, out: &mut W) -> Result<(), TarError> {
    reader.seek(SeekFrom::Start(entry.offset)).map_err(|_| TarError::Io)?;
    let copied = std::io::copy(&mut reader.take(entry.size), out).map_err(|_| TarError::Io)?;
    if copied != entry.size {
        return Err(TarError::Format);
    }
    Ok(())
}

/// A USTAR archive of `files` (name, data), as the release tool writes it (tests).
#[doc(hidden)]
pub fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        out.extend_from_slice(&header(name, data.len() as u64, b'0'));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out.resize(out.len().div_ceil(10_240) * 10_240, 0);
    out
}

/// One USTAR header block (tests build broken archives with it).
#[doc(hidden)]
pub fn header(name: &str, size: u64, kind: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name.as_bytes()[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn read(bytes: &[u8]) -> Result<Vec<Entry>, TarError> {
        entries(&mut Cursor::new(bytes), bytes.len() as u64, 4)
    }

    #[test]
    fn plain_files_are_listed_and_copied() {
        let tar = build(&[("a.bundle", b"hello"), ("a.bundle.sig", &[1u8; 600])]);
        let list = read(&tar).unwrap();
        assert_eq!(list.iter().map(|e| (e.name.as_str(), e.size)).collect::<Vec<_>>(), vec![("a.bundle", 5), ("a.bundle.sig", 600)]);
        let mut out = Vec::new();
        copy_entry(&mut Cursor::new(&tar), &list[1], &mut out).unwrap();
        assert_eq!(out, vec![1u8; 600]);
    }

    #[test]
    fn anything_else_is_refused() {
        assert_eq!(read(b"not a tar at all").unwrap_err(), TarError::Format);
        assert_eq!(read(&[0u8; 10_240]).map(|e| e.len()), Ok(0));
        for name in ["../x", "a/b", "/abs", ".hidden", "sp ace", ""] {
            assert_eq!(read(&build(&[(name, b"x")])).unwrap_err(), TarError::Entry, "{name}");
        }
        assert_eq!(read(&build(&[("a", b"x"), ("a", b"y")])).unwrap_err(), TarError::Entry, "twice");
        assert_eq!(read(&build(&[("a", b"1"), ("b", b"2"), ("c", b"3"), ("d", b"4"), ("e", b"5")])).unwrap_err(), TarError::TooMany);
        for kind in [b'2', b'5', b'x', b'L', b'1'] {
            let mut tar = header("link", 0, kind).to_vec();
            tar.resize(10_240, 0);
            assert_eq!(read(&tar).unwrap_err(), TarError::Entry);
        }
        let good = build(&[("a", b"hello")]);
        let mut bad_sum = good.clone();
        bad_sum[0] = b'b';
        assert_eq!(read(&bad_sum).unwrap_err(), TarError::Format);
        assert_eq!(read(&good[..512 + 100]).unwrap_err(), TarError::Format, "cut");
        let mut trailing = good.clone();
        let at = trailing.len() - 1;
        trailing[at] = 1;
        assert_eq!(read(&trailing).unwrap_err(), TarError::Format, "data after the end");
        let mut long_tail = good;
        long_tail.resize(long_tail.len() + 30_000, 0);
        assert_eq!(read(&long_tail).unwrap_err(), TarError::Format);
    }
}
