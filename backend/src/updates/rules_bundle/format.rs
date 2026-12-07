// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The `OMNIARB1` rules bundle format, written by `backend/tools/release/pack_rules.py` (releases)
//! and by [`pack_dir`] (tests); both produce the same bytes for the same folder.
//!
//! ```text
//! "OMNIARB1"                      8 bytes, magic
//! u32 big endian                  length of the header
//! header                          compact JSON {"version":"2026.12","sources":["malpedia",...],"files":N}
//! payload                         mask(deflate(container))
//! ```
//!
//! - container: the files sorted by path (bytewise), each `u16 BE path length, path (UTF-8),
//!   u32 BE data length, data`. Only rule files (`<source>/**/*.yar|*.yara`), `ATTRIBUTION.md` (root
//!   or source) and `<source>/LICENSE*` are allowed; names are plain ASCII (`[A-Za-z0-9._-]`
//!   segments, none starting with a dot), so no entry can point outside its folder.
//! - deflate: raw deflate (RFC 1951). The packers write stored blocks only: compressed output differs
//!   between zlib builds and versions, stored blocks are the same everywhere, so a release bundle can
//!   be rebuilt and compared byte for byte. The reader inflates any deflate stream.
//! - mask: XOR with the keystream `SHA-256(label) || SHA-256(previous block) || ...` of the label
//!   `omnia-rules-mask-v1`. This is NOT secrecy (the label is public): it only keeps rule text from
//!   sitting in plain on disk, where antivirus programs would flag the bundle as malware. The Ed25519
//!   signature of the whole bundle is what makes it trusted.
//!
//! Limits: 64 MB bundle, 256 MB unpacked, 20,000 files, 4 MB per file. The reader decodes one file
//! at a time and never writes anything to disk.

use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"OMNIARB1";
pub const MASK_LABEL: &[u8] = b"omnia-rules-mask-v1";
pub const MAX_BUNDLE_BYTES: u64 = crate::updates::manifest::MAX_RULES_BUNDLE_BYTES;
pub const MAX_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_FILES: usize = 20_000;
pub const MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 4096;
const MAX_PATH_BYTES: usize = 255;
const MAX_SEGMENTS: usize = 8;
const MAX_SEGMENT_BYTES: usize = 100;
const MAX_SOURCE_BYTES: usize = 64;
const MAX_SOURCES: usize = 32;
const STORED_BLOCK_BYTES: usize = 65_535;

/// Why a bundle was refused (logs and tests; the update routes report `bad_answer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleError {
    /// Not a bundle, broken stream, unsorted or trailing data.
    Format,
    /// Header missing, not canonical, or with bad values.
    Header,
    /// A file name that is not allowed (path outside the folder, wrong kind, too long).
    Name,
    /// Over one of the size or count limits.
    TooLarge,
    /// Missing or wrong signature (installed bundle).
    Signature,
    /// The file could not be read.
    Io,
}

impl BundleError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Header => "header",
            Self::Name => "name",
            Self::TooLarge => "too_large",
            Self::Signature => "signature",
            Self::Io => "io",
        }
    }
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: String,
    /// Source folders inside, sorted.
    pub sources: Vec<String>,
    pub files: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A `.yar` / `.yara` file under a source folder.
    Rule,
    /// `ATTRIBUTION.md` (root or source) or `<source>/LICENSE*`.
    Attribution,
}

/// `YYYY.MM` or `YYYY.MM.N` (the rules release version).
pub fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_source(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SOURCE_BYTES && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SEGMENT_BYTES && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// What an entry path is, `None` when it is not allowed in a bundle.
pub fn entry_kind(path: &str) -> Option<EntryKind> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return None;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_SEGMENTS || !segments.iter().all(|s| valid_segment(s)) {
        return None;
    }
    let last = segments[segments.len() - 1];
    if segments.len() == 1 {
        return (last == "ATTRIBUTION.md").then_some(EntryKind::Attribution);
    }
    if !valid_source(segments[0]) {
        return None;
    }
    let stem_ok = |ext: &str| last.strip_suffix(ext).is_some_and(|stem| !stem.is_empty());
    if stem_ok(".yar") || stem_ok(".yara") {
        return Some(EntryKind::Rule);
    }
    (segments.len() == 2 && (last == "ATTRIBUTION.md" || last.starts_with("LICENSE"))).then_some(EntryKind::Attribution)
}

/// The source folder of an entry (`None` for the root `ATTRIBUTION.md`).
pub fn entry_source(path: &str) -> Option<&str> {
    path.split_once('/').map(|(source, _)| source)
}

/// The XOR keystream of the mask (see the module documentation).
pub struct Mask {
    block: [u8; 32],
    used: usize,
}

impl Mask {
    pub fn new() -> Self {
        Self { block: Sha256::digest(MASK_LABEL).into(), used: 0 }
    }

    /// Masks (or unmasks: XOR is its own inverse) the next `buf.len()` bytes of the stream.
    pub fn apply(&mut self, buf: &mut [u8]) {
        for byte in buf {
            if self.used == self.block.len() {
                self.block = Sha256::digest(self.block).into();
                self.used = 0;
            }
            *byte ^= self.block[self.used];
            self.used += 1;
        }
    }
}

impl Default for Mask {
    fn default() -> Self {
        Self::new()
    }
}

/// The canonical header (the reader refuses any other spelling).
pub fn header_json(version: &str, sources: &[String], files: usize) -> String {
    format!(
        "{{\"version\":{},\"sources\":{},\"files\":{files}}}",
        serde_json::Value::from(version),
        serde_json::Value::from(sources.to_vec())
    )
}

/// Raw deflate made of stored blocks (no compression; the same bytes on every machine).
fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / STORED_BLOCK_BYTES * 5 + 5);
    let mut chunks = data.chunks(STORED_BLOCK_BYTES).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let len = chunk.len() as u16;
        out.push(u8::from(chunks.peek().is_none()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Encodes a header and entries as given, without any check (tests build broken bundles with it).
#[doc(hidden)]
pub fn encode_unchecked(header: &str, entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut container = Vec::new();
    for (path, data) in entries {
        container.extend_from_slice(&(path.len() as u16).to_be_bytes());
        container.extend_from_slice(path.as_bytes());
        container.extend_from_slice(&(data.len() as u32).to_be_bytes());
        container.extend_from_slice(data);
    }
    let mut payload = deflate_stored(&container);
    drop(container);
    Mask::new().apply(&mut payload);
    let mut out = Vec::with_capacity(MAGIC.len() + 4 + header.len() + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&payload);
    out
}

/// The sorted source folders of the entries, after checking names, kinds, order and limits.
fn checked_sources(entries: &[(String, Vec<u8>)]) -> Result<Vec<String>, BundleError> {
    if entries.is_empty() || entries.len() > MAX_FILES {
        return Err(BundleError::TooLarge);
    }
    let mut total: u64 = 0;
    let mut rules = 0usize;
    let mut sources = BTreeSet::new();
    for (i, (path, data)) in entries.iter().enumerate() {
        let kind = entry_kind(path).ok_or(BundleError::Name)?;
        if i > 0 && entries[i - 1].0.as_bytes() >= path.as_bytes() {
            return Err(BundleError::Format);
        }
        if data.len() > MAX_ENTRY_BYTES {
            return Err(BundleError::TooLarge);
        }
        total += (2 + path.len() + 4 + data.len()) as u64;
        rules += usize::from(kind == EntryKind::Rule);
        if let Some(source) = entry_source(path) {
            sources.insert(source.to_string());
        }
    }
    if total > MAX_UNPACKED_BYTES || sources.len() > MAX_SOURCES {
        return Err(BundleError::TooLarge);
    }
    if rules == 0 {
        return Err(BundleError::Format);
    }
    Ok(sources.into_iter().collect())
}

/// A bundle of `entries` (sorted by path, allowed names only, at least one rule file).
pub fn encode(version: &str, entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, BundleError> {
    if !valid_version(version) {
        return Err(BundleError::Header);
    }
    let sources = checked_sources(entries)?;
    let bundle = encode_unchecked(&header_json(version, &sources, entries.len()), entries);
    if bundle.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    Ok(bundle)
}

/// Why a folder could not be packed.
#[derive(Debug)]
pub enum PackError {
    /// A rule file that cannot be in a bundle (name, place or size): fix it, never drop it silently.
    RuleFile(String),
    Io(String),
    Bundle(BundleError),
}

impl std::fmt::Display for PackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuleFile(p) => write!(f, "rule file not allowed in a bundle: {p}"),
            Self::Io(e) => write!(f, "read error: {e}"),
            Self::Bundle(e) => write!(f, "bundle refused: {e}"),
        }
    }
}

fn is_rule_name(name: &str) -> bool {
    name.ends_with(".yar") || name.ends_with(".yara")
}

/// The files of a rules folder that go into a bundle, sorted. Hidden names and symbolic links are
/// skipped; other files that are not allowed are skipped too, except rule files (an error).
pub fn collect_dir(rules_dir: &Path) -> Result<Vec<(String, Vec<u8>)>, PackError> {
    let mut entries = Vec::new();
    let mut stack = vec![(rules_dir.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let listing = std::fs::read_dir(&dir).map_err(|e| PackError::Io(format!("{}: {e}", dir.display())))?;
        for entry in listing {
            let entry = entry.map_err(|e| PackError::Io(e.to_string()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().map_err(|e| PackError::Io(e.to_string()))?;
            if name.starts_with('.') || kind.is_symlink() {
                continue;
            }
            let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            if kind.is_dir() {
                stack.push((entry.path(), rel));
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            let allowed = entry_kind(&rel).is_some();
            if !allowed && is_rule_name(&name) {
                return Err(PackError::RuleFile(rel));
            }
            if !allowed {
                continue;
            }
            let data = std::fs::read(entry.path()).map_err(|e| PackError::Io(format!("{rel}: {e}")))?;
            if data.len() > MAX_ENTRY_BYTES {
                return Err(PackError::RuleFile(rel));
            }
            entries.push((rel, data));
        }
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(entries)
}

/// Packs a rules folder (`backend/rules/yara/` layout): the Rust twin of `pack_rules.py`.
pub fn pack_dir(rules_dir: &Path, version: &str) -> Result<Vec<u8>, PackError> {
    let entries = collect_dir(rules_dir)?;
    encode(version, &entries).map_err(PackError::Bundle)
}

fn parse_header(text: &str) -> Option<Header> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let map = value.as_object()?;
    if map.len() != 3 {
        return None;
    }
    let version = map.get("version")?.as_str()?.to_string();
    let sources: Vec<String> = map.get("sources")?.as_array()?.iter().map(|s| s.as_str().map(str::to_string)).collect::<Option<_>>()?;
    let files = usize::try_from(map.get("files")?.as_u64()?).ok()?;
    let sorted = sources.windows(2).all(|w| w[0] < w[1]);
    let ok = valid_version(&version)
        && !sources.is_empty()
        && sources.len() <= MAX_SOURCES
        && sources.iter().all(|s| valid_source(s))
        && sorted
        && (1..=MAX_FILES).contains(&files);
    // canonical spelling only: one bundle, one byte sequence
    (ok && header_json(&version, &sources, files) == text).then_some(Header { version, sources, files })
}

/// The header of a bundle and where its payload starts.
pub fn read_header(bytes: &[u8]) -> Result<(Header, usize), BundleError> {
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    if bytes.len() < MAGIC.len() + 4 || &bytes[..MAGIC.len()] != MAGIC {
        return Err(BundleError::Format);
    }
    let len = u32::from_be_bytes(bytes[8..12].try_into().unwrap_or_default()) as usize;
    if len > MAX_HEADER_BYTES || bytes.len() < 12 + len {
        return Err(BundleError::Header);
    }
    let text = std::str::from_utf8(&bytes[12..12 + len]).map_err(|_| BundleError::Header)?;
    let header = parse_header(text).ok_or(BundleError::Header)?;
    Ok((header, 12 + len))
}

/// Reads the masked payload, unmasking on the way.
struct Unmask<'a> {
    data: &'a [u8],
    pos: usize,
    mask: Mask,
}

impl Read for Unmask<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.mask.apply(&mut buf[..n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], BundleError> {
    let mut buf = [0u8; N];
    reader.read_exact(&mut buf).map_err(|_| BundleError::Format)?;
    Ok(buf)
}

/// Decodes the bundle one file at a time (in memory only), calling `visit(path, data)` for each in
/// order, and checks every limit and the whole structure. A `visit` error stops the walk.
pub fn for_each_entry(bytes: &[u8], mut visit: impl FnMut(&str, Vec<u8>) -> Result<(), BundleError>) -> Result<Header, BundleError> {
    let (header, offset) = read_header(bytes)?;
    let payload = &bytes[offset..];
    let mut decoder = DeflateDecoder::new(Unmask { data: payload, pos: 0, mask: Mask::new() });
    let mut previous = String::new();
    let mut total: u64 = 0;
    let mut rules = 0usize;
    let mut seen = BTreeSet::new();
    for _ in 0..header.files {
        let path_len = u16::from_be_bytes(read_array(&mut decoder)?) as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES {
            return Err(BundleError::Name);
        }
        let mut path = vec![0u8; path_len];
        decoder.read_exact(&mut path).map_err(|_| BundleError::Format)?;
        let path = String::from_utf8(path).map_err(|_| BundleError::Name)?;
        let kind = entry_kind(&path).ok_or(BundleError::Name)?;
        if !previous.is_empty() && previous.as_bytes() >= path.as_bytes() {
            return Err(BundleError::Format);
        }
        let data_len = u32::from_be_bytes(read_array(&mut decoder)?) as usize;
        total += (2 + path_len + 4 + data_len) as u64;
        if data_len > MAX_ENTRY_BYTES || total > MAX_UNPACKED_BYTES {
            return Err(BundleError::TooLarge);
        }
        let mut data = vec![0u8; data_len];
        decoder.read_exact(&mut data).map_err(|_| BundleError::Format)?;
        if let Some(source) = entry_source(&path) {
            if !header.sources.iter().any(|s| s == source) {
                return Err(BundleError::Header);
            }
            seen.insert(source.to_string());
        }
        rules += usize::from(kind == EntryKind::Rule);
        visit(&path, data)?;
        previous = path;
    }
    let mut extra = [0u8; 1];
    if !matches!(decoder.read(&mut extra), Ok(0)) || decoder.total_in() != payload.len() as u64 {
        return Err(BundleError::Format);
    }
    if rules == 0 || seen.len() != header.sources.len() {
        return Err(BundleError::Format);
    }
    Ok(header)
}

/// Every file of a bundle in memory (tests and tools; the engine uses [`for_each_entry`]).
pub fn unpack(bytes: &[u8]) -> Result<(Header, Vec<(String, Vec<u8>)>), BundleError> {
    let mut entries = Vec::new();
    let header = for_each_entry(bytes, |path, data| {
        entries.push((path.to_string(), data));
        Ok(())
    })?;
    Ok((header, entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, marker: &str) -> Vec<u8> {
        format!("rule {name} {{ strings: $m = \"{marker}\" condition: $m }}\n").into_bytes()
    }

    fn sample() -> Vec<(String, Vec<u8>)> {
        vec![
            ("ATTRIBUTION.md".into(), b"# rules\n".to_vec()),
            ("omnia/LICENSE".into(), b"own rules\n".to_vec()),
            ("omnia/a.yara".into(), rule("A", "OMNIA-UNIT-A")),
            ("omnia/sub/b.yar".into(), rule("B", "OMNIA-UNIT-B")),
            ("other/c.yar".into(), rule("C", "OMNIA-UNIT-C")),
        ]
    }

    #[test]
    fn round_trip_keeps_every_file() {
        let bundle = encode("2026.12", &sample()).unwrap();
        let (header, entries) = unpack(&bundle).unwrap();
        assert_eq!(header, Header { version: "2026.12".into(), sources: vec!["omnia".into(), "other".into()], files: 5 });
        assert_eq!(entries, sample());
        assert!(bundle.starts_with(b"OMNIARB1"));
        let text = String::from_utf8_lossy(&bundle);
        assert!(text.contains(r#"{"version":"2026.12","sources":["omnia","other"],"files":5}"#));
    }

    #[test]
    fn the_mask_hides_rule_text() {
        let bundle = encode("2026.12", &sample()).unwrap();
        let hay = String::from_utf8_lossy(&bundle);
        for needle in ["OMNIA-UNIT-A", "OMNIA-UNIT-B", "rule A", "strings:", "condition"] {
            assert!(!hay.contains(needle), "{needle} visible in the bundle");
        }
    }

    #[test]
    fn mask_keystream_is_the_sha256_chain() {
        let mut zeros = [0u8; 64];
        Mask::new().apply(&mut zeros);
        let first: [u8; 32] = Sha256::digest(MASK_LABEL).into();
        let second: [u8; 32] = Sha256::digest(first).into();
        assert_eq!(&zeros[..32], &first);
        assert_eq!(&zeros[32..], &second);
        // applied in pieces, the stream continues where it stopped
        let mut a = [7u8; 70];
        let mut b = [7u8; 70];
        Mask::new().apply(&mut a);
        let mut m = Mask::new();
        m.apply(&mut b[..5]);
        m.apply(&mut b[5..33]);
        m.apply(&mut b[33..]);
        assert_eq!(a, b);
    }

    #[test]
    fn stored_blocks_split_at_64k() {
        let data = vec![9u8; STORED_BLOCK_BYTES + 10];
        let out = deflate_stored(&data);
        assert_eq!(out.len(), data.len() + 10);
        assert_eq!(out[0], 0);
        assert_eq!(out[5 + STORED_BLOCK_BYTES], 1);
        let mut back = Vec::new();
        DeflateDecoder::new(out.as_slice()).read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn names_outside_the_folder_or_of_other_kinds_are_refused() {
        for bad in ["../evil.yar", "/etc/evil.yar", "omnia/../../evil.yar", "omnia/.hidden.yar", "omnia\\x.yar", "evil.yar", "omnia/x.exe",
                    "omnia/sub/LICENSE", "omnia/.yar", "om nia/x.yar", "omnia//x.yar", "omnia/./x.yar", "README.md", ""] {
            assert_eq!(entry_kind(bad), None, "{bad}");
        }
        let long = format!("omnia/{}.yar", "a".repeat(250));
        assert_eq!(entry_kind(&long), None);
        let deep = format!("omnia/{}x.yar", "d/".repeat(8));
        assert_eq!(entry_kind(&deep), None);
        assert_eq!(entry_kind("omnia/LICENSE.md"), Some(EntryKind::Attribution));
        assert_eq!(entry_kind("reversinglabs/backdoor/Win32.Backdoor.Konni.yara"), Some(EntryKind::Rule));
    }

    #[test]
    fn crafted_bundles_are_refused() {
        let header = |files: usize| header_json("2026.12", &["omnia".to_string()], files);
        let slip = encode_unchecked(&header(1), &[("omnia/../../x.yar".into(), rule("X", "X1"))]);
        assert_eq!(unpack(&slip).unwrap_err(), BundleError::Name);
        let absolute = encode_unchecked(&header(1), &[("/omnia/x.yar".into(), rule("X", "X1"))]);
        assert_eq!(unpack(&absolute).unwrap_err(), BundleError::Name);
        let unsorted = encode_unchecked(&header(2), &[("omnia/b.yar".into(), rule("B", "B1")), ("omnia/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&unsorted).unwrap_err(), BundleError::Format);
        let duplicate = encode_unchecked(&header(2), &[("omnia/a.yar".into(), rule("A", "A1")), ("omnia/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&duplicate).unwrap_err(), BundleError::Format);
        let undeclared = encode_unchecked(&header(1), &[("other/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&undeclared).unwrap_err(), BundleError::Header);
        let missing = encode_unchecked(&header(2), &[("omnia/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&missing).unwrap_err(), BundleError::Format);
        let extra = encode_unchecked(&header(1), &[("omnia/a.yar".into(), rule("A", "A1")), ("omnia/b.yar".into(), rule("B", "B1"))]);
        assert_eq!(unpack(&extra).unwrap_err(), BundleError::Format);
        let only_licence = encode_unchecked(&header(1), &[("omnia/LICENSE".into(), b"x".to_vec())]);
        assert_eq!(unpack(&only_licence).unwrap_err(), BundleError::Format);
        let too_many = encode_unchecked(&header(MAX_FILES + 1), &[("omnia/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&too_many).unwrap_err(), BundleError::Header);
        let big = encode_unchecked(&header(1), &[("omnia/a.yar".into(), vec![b'a'; MAX_ENTRY_BYTES + 1])]);
        assert_eq!(unpack(&big).unwrap_err(), BundleError::TooLarge);
        let spaced = encode_unchecked(r#"{"version": "2026.12","sources":["omnia"],"files":1}"#, &[("omnia/a.yar".into(), rule("A", "A1"))]);
        assert_eq!(unpack(&spaced).unwrap_err(), BundleError::Header);
        let mut trailing = encode("2026.12", &[("omnia/a.yar".into(), rule("A", "A1"))]).unwrap();
        trailing.push(0);
        assert_eq!(unpack(&trailing).unwrap_err(), BundleError::Format);
        assert_eq!(unpack(b"PK\x03\x04 not a bundle").unwrap_err(), BundleError::Format);
    }

    #[test]
    fn every_flipped_byte_is_noticed_or_harmless() {
        // without the signature a flipped byte may still decode: the payload checks catch structure
        // damage, the Ed25519 signature (mod.rs) catches the rest
        let bundle = encode("2026.12", &sample()).unwrap();
        let mut broken = bundle.clone();
        broken[3] ^= 1;
        assert_eq!(unpack(&broken).unwrap_err(), BundleError::Format);
        let mut broken = bundle;
        let at = broken.len() - 100;
        broken[at] ^= 0x55;
        let changed = unpack(&broken).map(|(_, e)| e != sample()).unwrap_or(true);
        assert!(changed);
    }

    #[test]
    fn encode_checks_its_input() {
        assert_eq!(encode("2026-12", &sample()).unwrap_err(), BundleError::Header);
        assert_eq!(encode("2026.12", &[]).unwrap_err(), BundleError::TooLarge);
        let mut unsorted = sample();
        unsorted.swap(1, 2);
        assert_eq!(encode("2026.12", &unsorted).unwrap_err(), BundleError::Format);
        assert_eq!(encode("2026.12", &[("../x.yar".into(), vec![])]).unwrap_err(), BundleError::Name);
    }

    #[test]
    fn collect_dir_skips_hidden_and_foreign_files_but_not_bad_rules() {
        let root = std::env::temp_dir().join(format!("omnia_pack_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("omnia/sub")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("ATTRIBUTION.md"), "a").unwrap();
        std::fs::write(root.join("omnia/a.yara"), rule("A", "A1")).unwrap();
        std::fs::write(root.join("omnia/sub/b.yar"), rule("B", "B1")).unwrap();
        std::fs::write(root.join("omnia/README.md"), "skip").unwrap();
        std::fs::write(root.join("omnia/.DS_Store"), "skip").unwrap();
        std::fs::write(root.join(".git/x.yar"), "skip").unwrap();
        let names: Vec<String> = collect_dir(&root).unwrap().into_iter().map(|(p, _)| p).collect();
        assert_eq!(names, vec!["ATTRIBUTION.md", "omnia/a.yara", "omnia/sub/b.yar"]);
        std::fs::write(root.join("loose.yar"), rule("L", "L1")).unwrap();
        assert!(matches!(collect_dir(&root), Err(PackError::RuleFile(p)) if p == "loose.yar"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
