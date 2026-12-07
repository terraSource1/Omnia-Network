// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The `OMNIAPK1` customisation pack format: the framing of the rules bundle (magic, header length,
//! canonical JSON header, then the entries), without compression or mask, since a pack is small and
//! holds only data.
//!
//! ```text
//! "OMNIAPK1"            8 bytes, magic
//! u32 big endian        length of the header
//! header                compact JSON {"pack_id","version","created_at","label","contents":[paths]}
//! entries               in the order of `contents`: u16 BE path length, path, u32 BE data length, data
//! ```
//!
//! The header is canonical (one pack, one byte sequence), `contents` lists every entry path once, in
//! bytewise order, and nothing follows the last entry. Which paths may appear is `entry_kind`.

use super::PackError;
use serde_json::{json, Value};

pub const MAGIC: &[u8; 8] = b"OMNIAPK1";
/// Largest pack file (plain or encrypted) and largest upload.
pub const MAX_PACK_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 64;
const MAX_HEADER_BYTES: usize = 8192;
const MAX_ID_CHARS: usize = 48;
pub const MAX_LABEL_CHARS: usize = 120;
const MAX_NAME_CHARS: usize = 48;

/// The sectors a tailored template may replace (`sector_templates::Sector` keys).
pub const SECTORS: [&str; 4] = ["hospital", "logistics", "manufacturing", "corporate"];

/// What an allowed entry is; anything else refuses the whole pack (`pack_entry_not_allowed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// `branding/logo.png` or `branding/logo.webp`
    Logo,
    /// `branding/theme.json`
    Theme,
    /// `sector_templates/<sector>.json`
    SectorTemplate,
    /// `snmp_templates/<name>.json`
    SnmpTemplate,
    /// `recognition/<name>.json`
    Recognition,
    /// `settings.json`
    Settings,
}

impl EntryKind {
    /// Largest file of the kind.
    pub fn max_bytes(self) -> usize {
        match self {
            Self::Logo => 1024 * 1024,
            Self::Theme | Self::Settings => 4096,
            Self::SectorTemplate => 512 * 1024,
            Self::SnmpTemplate => 64 * 1024,
            Self::Recognition => 256 * 1024,
        }
    }
}

/// `[a-z0-9]` then `[a-z0-9_-]`, at most `max` characters.
pub fn valid_name(name: &str, max: usize) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.chars().count() <= max
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn valid_pack_id(id: &str) -> bool {
    id.len() >= 2 && valid_name(id, MAX_ID_CHARS)
}

/// The kind of an entry path, `None` when the path is not allowed in a pack.
pub fn entry_kind(path: &str) -> Option<EntryKind> {
    match path {
        "branding/logo.png" | "branding/logo.webp" => return Some(EntryKind::Logo),
        "branding/theme.json" => return Some(EntryKind::Theme),
        "settings.json" => return Some(EntryKind::Settings),
        _ => {}
    }
    let (folder, file) = path.split_once('/')?;
    let stem = file.strip_suffix(".json")?;
    if !valid_name(stem, MAX_NAME_CHARS) {
        return None;
    }
    match folder {
        "sector_templates" if SECTORS.contains(&stem) => Some(EntryKind::SectorTemplate),
        "snmp_templates" => Some(EntryKind::SnmpTemplate),
        "recognition" => Some(EntryKind::Recognition),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub pack_id: String,
    pub version: String,
    pub created_at: String,
    /// Shown to the Admin; untrusted text (escaped by the page).
    pub label: String,
    pub contents: Vec<String>,
}

pub fn valid_label(label: &str) -> bool {
    label.trim() == label && !label.is_empty() && label.chars().count() <= MAX_LABEL_CHARS && !label.chars().any(char::is_control)
}

/// The canonical header JSON (the reader refuses any other spelling).
pub fn header_json(h: &Header) -> String {
    json!({ "pack_id": h.pack_id, "version": h.version, "created_at": h.created_at, "label": h.label, "contents": h.contents }).to_string()
}

fn checked_header(h: &Header) -> Result<(), PackError> {
    let sorted = h.contents.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes());
    let ok = valid_pack_id(&h.pack_id)
        && crate::updates::manifest::valid_version(&h.version)
        && chrono::DateTime::parse_from_rfc3339(&h.created_at).is_ok()
        && valid_label(&h.label)
        && !h.contents.is_empty()
        && h.contents.len() <= MAX_ENTRIES
        && sorted;
    if !ok {
        return Err(PackError::BadPack);
    }
    if let Some(bad) = h.contents.iter().find(|p| entry_kind(p).is_none()) {
        return Err(PackError::EntryNotAllowed(bad.chars().take(200).collect()));
    }
    let logos = h.contents.iter().filter(|p| entry_kind(p) == Some(EntryKind::Logo)).count();
    if logos > 1 {
        return Err(PackError::EntryNotAllowed("branding/logo.webp".into()));
    }
    Ok(())
}

fn parse_header(text: &str) -> Result<Header, PackError> {
    let value: Value = serde_json::from_str(text).map_err(|_| PackError::BadPack)?;
    let map = value.as_object().filter(|m| m.len() == 5).ok_or(PackError::BadPack)?;
    let text_of = |key: &str| map.get(key).and_then(Value::as_str).map(str::to_string).ok_or(PackError::BadPack);
    let contents = map
        .get("contents")
        .and_then(Value::as_array)
        .ok_or(PackError::BadPack)?
        .iter()
        .map(|p| p.as_str().map(str::to_string).ok_or(PackError::BadPack))
        .collect::<Result<Vec<_>, _>>()?;
    let header = Header { pack_id: text_of("pack_id")?, version: text_of("version")?, created_at: text_of("created_at")?, label: text_of("label")?, contents };
    checked_header(&header)?;
    if header_json(&header) != text {
        return Err(PackError::BadPack);
    }
    Ok(header)
}

/// A pack of `entries` (sorted by path, allowed paths only, each within its size).
pub fn encode(pack_id: &str, version: &str, created_at: &str, label: &str, entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, PackError> {
    let header = Header {
        pack_id: pack_id.into(),
        version: version.into(),
        created_at: created_at.into(),
        label: label.into(),
        contents: entries.iter().map(|(p, _)| p.clone()).collect(),
    };
    checked_header(&header)?;
    for (path, data) in entries {
        if data.len() > entry_kind(path).map_or(0, EntryKind::max_bytes) {
            return Err(PackError::EntryInvalid(path.clone()));
        }
    }
    let pack = encode_unchecked(&header_json(&header), entries);
    if pack.len() as u64 > MAX_PACK_BYTES {
        return Err(PackError::TooLarge);
    }
    Ok(pack)
}

/// Encodes a header and entries as given, without any check (tests build broken packs with it).
#[doc(hidden)]
pub fn encode_unchecked(header: &str, entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(header.as_bytes());
    for (path, data) in entries {
        out.extend_from_slice(&(path.len() as u16).to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

pub fn is_plain_pack(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], PackError> {
    let end = pos.checked_add(n).filter(|e| *e <= bytes.len()).ok_or(PackError::BadPack)?;
    let out = &bytes[*pos..end];
    *pos = end;
    Ok(out)
}

/// The header and every entry of a plain pack, after the structure checks (entry content is
/// validated by `validate`).
pub fn decode(bytes: &[u8]) -> Result<(Header, Vec<(String, Vec<u8>)>), PackError> {
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(PackError::TooLarge);
    }
    if !is_plain_pack(bytes) || bytes.len() < MAGIC.len() + 4 {
        return Err(PackError::BadPack);
    }
    let mut pos = MAGIC.len();
    let len = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().map_err(|_| PackError::BadPack)?) as usize;
    if len > MAX_HEADER_BYTES {
        return Err(PackError::BadPack);
    }
    let text = std::str::from_utf8(take(bytes, &mut pos, len)?).map_err(|_| PackError::BadPack)?;
    let header = parse_header(text)?;
    let mut entries = Vec::with_capacity(header.contents.len());
    for expected in &header.contents {
        let path_len = u16::from_be_bytes(take(bytes, &mut pos, 2)?.try_into().map_err(|_| PackError::BadPack)?) as usize;
        let path = take(bytes, &mut pos, path_len)?;
        if path != expected.as_bytes() {
            return Err(PackError::BadPack);
        }
        let data_len = u32::from_be_bytes(take(bytes, &mut pos, 4)?.try_into().map_err(|_| PackError::BadPack)?) as usize;
        let kind = entry_kind(expected).ok_or_else(|| PackError::EntryNotAllowed(expected.clone()))?;
        if data_len > kind.max_bytes() {
            return Err(PackError::EntryInvalid(expected.clone()));
        }
        entries.push((expected.clone(), take(bytes, &mut pos, data_len)?.to_vec()));
    }
    if pos != bytes.len() {
        return Err(PackError::BadPack);
    }
    Ok((header, entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "2026-11-11T10:00:00Z";

    fn sample() -> Vec<(String, Vec<u8>)> {
        vec![("branding/theme.json".into(), br##"{"accent":"#112233"}"##.to_vec()), ("settings.json".into(), br#"{"company_name":"ACME"}"#.to_vec())]
    }

    #[test]
    fn round_trip_and_canonical_header() {
        let pack = encode("acme-hospital", "1.0.0", AT, "ACME branding", &sample()).unwrap();
        let (header, entries) = decode(&pack).unwrap();
        assert_eq!(header.pack_id, "acme-hospital");
        assert_eq!(header.contents, vec!["branding/theme.json", "settings.json"]);
        assert_eq!(entries, sample());
        assert!(pack.starts_with(b"OMNIAPK1"));
        let spaced = r#"{"pack_id": "acme","version":"1.0.0","created_at":"2026-11-11T10:00:00Z","label":"x","contents":["settings.json"]}"#;
        assert_eq!(decode(&encode_unchecked(spaced, &sample()[1..])).unwrap_err(), PackError::BadPack);
    }

    #[test]
    fn only_allowed_paths() {
        for ok in ["branding/logo.png", "branding/logo.webp", "branding/theme.json", "settings.json", "sector_templates/hospital.json", "snmp_templates/acme-ups.json", "recognition/acme_plc.json"] {
            assert!(entry_kind(ok).is_some(), "{ok}");
        }
        for bad in ["branding/logo.svg", "branding/logo.jpg", "../settings.json", "/settings.json", "sector_templates/school.json", "snmp_templates/../x.json", "snmp_templates/Up.json",
                    "recognition/a.js", "recognition/sub/a.json", "frontend/index.html", "omnia_backend_rust", "snmp_templates/.json", "settings.json/x", "plugins/x.so", ""] {
            assert_eq!(entry_kind(bad), None, "{bad}");
        }
        let header = r#"{"pack_id":"acme","version":"1.0.0","created_at":"2026-11-11T10:00:00Z","label":"x","contents":["branding/logo.svg"]}"#;
        assert_eq!(decode(&encode_unchecked(header, &[("branding/logo.svg".into(), b"<svg/>".to_vec())])).unwrap_err(), PackError::EntryNotAllowed("branding/logo.svg".into()));
    }

    #[test]
    fn broken_packs_are_refused() {
        let pack = encode("acme", "1.0.0", AT, "x", &sample()).unwrap();
        let mut trailing = pack.clone();
        trailing.push(0);
        assert_eq!(decode(&trailing).unwrap_err(), PackError::BadPack);
        assert_eq!(decode(&pack[..pack.len() - 1]).unwrap_err(), PackError::BadPack);
        assert_eq!(decode(b"OMNIARB1\0\0\0\0").unwrap_err(), PackError::BadPack);
        let mut unsorted = sample();
        unsorted.reverse();
        assert_eq!(encode("acme", "1.0.0", AT, "x", &unsorted).unwrap_err(), PackError::BadPack);
        for (id, version, label) in [("A", "1.0.0", "x"), ("acme", "1.0", "x"), ("acme", "1.0.0", ""), ("acme", "1.0.0", "a\u{7}b")] {
            assert_eq!(encode(id, version, AT, label, &sample()).unwrap_err(), PackError::BadPack, "{id} {version} {label}");
        }
        let two_logos = vec![("branding/logo.png".to_string(), vec![1]), ("branding/logo.webp".to_string(), vec![1])];
        assert!(matches!(encode("acme", "1.0.0", AT, "x", &two_logos), Err(PackError::EntryNotAllowed(_))));
        let big = vec![("settings.json".to_string(), vec![b' '; 5000])];
        assert_eq!(encode("acme", "1.0.0", AT, "x", &big).unwrap_err(), PackError::EntryInvalid("settings.json".into()));
    }
}
