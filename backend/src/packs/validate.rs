// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The check of every pack entry, with the validators Omnia uses for its own data. One failing
//! entry refuses the whole pack (`pack_entry_invalid` with its path).

use super::format::{entry_kind, EntryKind};
use super::PackError;
use crate::sector_templates::Sector;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

/// Largest logo picture (pixels per side) a pack may hold.
const MAX_LOGO_SIDE: u32 = 4096;
const MAX_LOGO_ALLOC: u64 = 64 * 1024 * 1024;

/// A setting a pack may prepare, with its type and range. Never users, passwords, tokens or a
/// security switch: only the company name, the digest language and the hours of the daily jobs.
#[derive(Clone, Copy)]
enum Allowed {
    Text { max_chars: usize },
    Language,
    Int { min: i64, max: i64 },
}

const ALLOWED_SETTINGS: [(&str, Allowed); 7] = [
    ("company_name", Allowed::Text { max_chars: 100 }),
    (crate::digests::LANGUAGE_KEY, Allowed::Language),
    (crate::digests::MORNING_HOUR_KEY, Allowed::Int { min: 0, max: 23 }),
    (crate::digests::WEEKLY_DAY_KEY, Allowed::Int { min: 1, max: 7 }),
    (crate::digests::WEEKLY_HOUR_KEY, Allowed::Int { min: 0, max: 23 }),
    (crate::nightly_scan::HOUR_KEY, Allowed::Int { min: 0, max: 23 }),
    (crate::network_config_check::HOUR_KEY, Allowed::Int { min: 0, max: 23 }),
];

/// The setting keys a pack may write (docs and tests).
pub fn allowed_setting_keys() -> Vec<&'static str> {
    ALLOWED_SETTINGS.iter().map(|(k, _)| *k).collect()
}

fn setting_value(kind: Allowed, value: &Value) -> Option<String> {
    match kind {
        Allowed::Text { max_chars } => {
            let text = value.as_str()?;
            (!text.is_empty() && text.trim() == text && text.chars().count() <= max_chars && !text.chars().any(char::is_control)).then(|| text.to_string())
        }
        Allowed::Language => value.as_str().filter(|l| crate::ai_writer::LANGUAGES.contains(l)).map(str::to_string),
        Allowed::Int { min, max } => value.as_i64().filter(|n| (min..=max).contains(n)).map(|n| n.to_string()),
    }
}

/// `settings.json`: a JSON object of allowed keys only, each value of its type and range.
pub fn parse_settings(bytes: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) else { return Err("bad_json") };
    if map.is_empty() {
        return Err("empty");
    }
    map.iter()
        .map(|(key, value)| {
            let (_, kind) = ALLOWED_SETTINGS.iter().find(|(k, _)| k == key).ok_or("key_not_allowed")?;
            setting_value(*kind, value).map(|v| (key.clone(), v)).ok_or("bad_value")
        })
        .collect()
}

/// A real PNG or WebP picture of a sane size (the extension must match the content). SVG is never
/// accepted: it can carry script.
pub fn check_logo(path: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let (format, magic_ok) = if path.ends_with(".png") {
        (image::ImageFormat::Png, bytes.starts_with(b"\x89PNG\r\n\x1a\n"))
    } else {
        (image::ImageFormat::WebP, bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
    };
    if !magic_ok {
        return Err("not_an_image");
    }
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_LOGO_SIDE);
    limits.max_image_height = Some(MAX_LOGO_SIDE);
    limits.max_alloc = Some(MAX_LOGO_ALLOC);
    reader.limits(limits);
    reader.decode().map(|_| ()).map_err(|_| "not_an_image")
}

fn stem(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path).trim_end_matches(".json")
}

/// The settings a pack prepares, after every entry passed its check.
pub fn validate_entries(root: &Path, entries: &[(String, Vec<u8>)]) -> Result<Vec<(String, String)>, PackError> {
    let mut settings = Vec::new();
    let mut snmp_ids = HashSet::new();
    for (path, bytes) in entries {
        let kind = entry_kind(path).ok_or_else(|| PackError::EntryNotAllowed(path.clone()))?;
        let invalid = |reason: &str| {
            tracing::info!("Customisation pack: entry {path} refused ({reason})");
            PackError::EntryInvalid(path.clone())
        };
        if bytes.len() > kind.max_bytes() {
            return Err(invalid("too_large"));
        }
        match kind {
            EntryKind::Logo => check_logo(path, bytes).map_err(invalid)?,
            EntryKind::Theme => crate::branding::parse_theme(bytes).map(|_| ()).map_err(invalid)?,
            EntryKind::Settings => settings = parse_settings(bytes).map_err(invalid)?,
            EntryKind::Recognition => crate::iot::pack_rules::validate(bytes).map(|_| ()).map_err(invalid)?,
            EntryKind::SectorTemplate => {
                let sector = Sector::from_key(stem(path)).ok_or_else(|| invalid("unknown_sector"))?;
                crate::sector_templates::parse_pack_template(sector, bytes).map_err(|e| invalid(&e))?;
            }
            EntryKind::SnmpTemplate => {
                use crate::snmp::templates;
                let template = templates::parse_template(bytes, templates::sha256_hex(bytes)).map_err(invalid)?;
                // a pack adds templates; it never replaces a shipped one (or another of its own)
                if templates::builtin(root).get(&template.id).is_some() || !snmp_ids.insert(template.id) {
                    return Err(invalid("duplicate_id"));
                }
            }
        }
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png() -> Vec<u8> {
        let mut out = Vec::new();
        image::DynamicImage::new_rgba8(20, 10).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn settings_are_an_allow_list() {
        assert_eq!(parse_settings(br#"{"company_name":"ACME Spa","morning_summary_hour":7}"#).unwrap().len(), 2);
        for (bad, code) in [
            (r#"{"admin_2fa_required":"false"}"#, "key_not_allowed"),
            (r#"{"password":"x"}"#, "key_not_allowed"),
            (r#"{"company_name":""}"#, "bad_value"),
            (r#"{"company_name":"a\u0000b"}"#, "bad_value"),
            (r#"{"morning_summary_hour":24}"#, "bad_value"),
            (r#"{"weekly_report_day":0}"#, "bad_value"),
            (r#"{"digest_language":"xx"}"#, "bad_value"),
            (r#"{"morning_summary_hour":"7"}"#, "bad_value"),
            (r#"{}"#, "empty"),
            (r#"[1]"#, "bad_json"),
        ] {
            assert_eq!(parse_settings(bad.as_bytes()).unwrap_err(), code, "{bad}");
        }
        assert!(allowed_setting_keys().iter().all(|k| !k.contains("password") && !k.contains("token") && !k.contains("2fa")));
    }

    #[test]
    fn logos_must_be_real_pictures() {
        assert_eq!(check_logo("branding/logo.png", &png()), Ok(()));
        assert_eq!(check_logo("branding/logo.webp", &png()), Err("not_an_image"), "a PNG named .webp");
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
        assert_eq!(check_logo("branding/logo.png", svg), Err("not_an_image"));
        let mut truncated = png();
        truncated.truncate(30);
        assert_eq!(check_logo("branding/logo.png", &truncated), Err("not_an_image"));
    }
}
