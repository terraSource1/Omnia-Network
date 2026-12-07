// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Company name, logo and colours (white-label), as `BrandingManager` in src/core/branding.py.
//!
//! The user's files live in `data/branding/` (session 19g), outside `manifest::PAYLOAD_PATHS`, so
//! an update that replaces `frontend/` never removes them: `custom_logo.png` (plus a WebP copy)
//! and `theme.json` (colours, from a customisation pack). The static file server answers
//! `assets/custom_logo.png|webp` from this folder (`static_files.rs`), so the logo URL is the same
//! as before. A logo left in `frontend/assets/` by an older version is moved here once at startup.
//!
//! Read only for users (session 4g): the logo, the company name and the colours come from a
//! signed customisation pack (`packs/`), a TerraSource service; there is no upload or reset route.

use image::{imageops::FilterType, DynamicImage, ImageDecoder, ImageFormat, ImageReader};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const DEFAULT_NAME: &str = "Omnia-Network";
/// No default logo: without a pack the menu shows the written name only (no Omnia symbol).
const DEFAULT_LOGO_URL: &str = "";
pub const CUSTOM_LOGO: &str = "custom_logo.png";
pub const CUSTOM_LOGO_WEBP: &str = "custom_logo.webp";
pub const THEME_FILE: &str = "theme.json";
/// The user's branding files, relative to the project root.
pub const DIR: &str = "data/branding";
/// Static paths answered from `DIR` instead of the frontend folder.
pub const SERVED_FILES: [&str; 2] = [CUSTOM_LOGO, CUSTOM_LOGO_WEBP];
/// Larger logos are scaled down to fit this box, keeping the aspect ratio.
const MAX_DIMENSION: u32 = 600;
/// Largest logo accepted, read from the image header before anything is decoded: a 24 KB PNG
/// of 5000x5000 pixels took the server to 216 MB (security test 2026-11-17, B23).
const MAX_LOGO_PIXELS: u64 = 4096 * 4096;
/// Decoder limits on top: no side above this, no single allocation above [`MAX_DECODE_ALLOC`].
const MAX_LOGO_SIDE: u32 = 8192;
const MAX_DECODE_ALLOC: u64 = 96 * 1024 * 1024;
const TOO_LARGE: &str = "Image too large: at most 16 megapixels (for example 4096x4096).";
/// The company name is shown on every page and printed on the reports, also to visitors before login.
const MAX_COMPANY_NAME_CHARS: usize = 120;
/// The colours a theme may set (CSS variables of the page), each `#rrggbb`.
pub const THEME_KEYS: [&str; 4] = ["accent", "background", "text_primary", "text_secondary"];
const MAX_THEME_BYTES: usize = 4096;

pub struct Branding {
    dir: PathBuf,
}

fn mtime_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

async fn upsert(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

fn is_colour(value: &str) -> bool {
    value.len() == 7 && value.starts_with('#') && value[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// A theme file: a JSON object of `THEME_KEYS` (at least one) with `#rrggbb` values, nothing else.
pub fn parse_theme(bytes: &[u8]) -> Result<Map<String, Value>, &'static str> {
    if bytes.len() > MAX_THEME_BYTES {
        return Err("too_large");
    }
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) else { return Err("bad_json") };
    if map.is_empty() {
        return Err("empty");
    }
    for (key, value) in &map {
        if !THEME_KEYS.contains(&key.as_str()) {
            return Err("unknown_key");
        }
        if !value.as_str().is_some_and(is_colour) {
            return Err("bad_colour");
        }
    }
    Ok(map)
}

/// Moves a logo an older version wrote into `frontend/assets/` to `dir`, once (startup).
fn migrate_from_frontend(dir: &Path, assets: &Path) {
    for name in SERVED_FILES {
        let old = assets.join(name);
        if !old.is_file() {
            continue;
        }
        let new = dir.join(name);
        let moved = std::fs::create_dir_all(dir).and_then(|_| {
            if new.exists() {
                return Ok(());
            }
            std::fs::rename(&old, &new).or_else(|_| std::fs::copy(&old, &new).map(|_| ()))
        });
        match moved.and_then(|_| if old.exists() { std::fs::remove_file(&old) } else { Ok(()) }) {
            Ok(()) => tracing::info!("Branding: {name} moved to {DIR}/ (kept across updates)"),
            Err(e) => tracing::warn!("Branding: {name} not moved to {DIR}/: {e}"),
        }
    }
}

impl Branding {
    /// The branding of `project_root`, after moving an older logo out of `web_dir`.
    pub fn new(project_root: &Path, web_dir: &Path) -> Self {
        let dir = project_root.join(DIR);
        migrate_from_frontend(&dir, &web_dir.join("assets"));
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The pack theme in use, `None` without one (or with a file that no longer passes the checks).
    pub fn theme(&self) -> Option<Map<String, Value>> {
        let bytes = std::fs::read(self.dir.join(THEME_FILE)).ok()?;
        parse_theme(&bytes).ok()
    }

    pub async fn get(&self, pool: &SqlitePool) -> Value {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM system_settings WHERE key IN ('company_name', 'custom_logo_active')")
                .fetch_all(pool)
                .await
                .unwrap_or_default();
        let value = |key: &str| rows.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        // a name stored by an older version may be any length and hold direction characters
        let stored = value("company_name").map(company_name_text).unwrap_or_default();
        let company_name = if stored.is_empty() { DEFAULT_NAME } else { stored.as_str() };
        let logo = self.dir.join(CUSTOM_LOGO);
        let custom = (value("custom_logo_active") == Some("1")).then(|| mtime_secs(&logo)).flatten();
        json!({
            "company_name": company_name,
            "has_custom_logo": custom.is_some(),
            "logo_url": custom.map(|m| format!("assets/{CUSTOM_LOGO}?v={m}")).unwrap_or_else(|| DEFAULT_LOGO_URL.into()),
            "theme": self.theme(),
        })
    }

    /// A pack's logo (already checked to be a real PNG or WebP image), shrunk to fit 600x600.
    pub async fn install_logo(&self, pool: &SqlitePool, bytes: &[u8]) -> Result<(), String> {
        // decoded before anything is written: a file that is not a usable image changes nothing
        let image = adapt(bytes)?;
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        image.save_with_format(self.dir.join(CUSTOM_LOGO), ImageFormat::Png).map_err(|e| e.to_string())?;
        if let Err(e) = image.save_with_format(self.dir.join(CUSTOM_LOGO_WEBP), ImageFormat::WebP) {
            tracing::debug!("WebP copy of the logo skipped: {e}");
        }
        upsert(pool, "custom_logo_active", "1").await.map_err(|e| e.to_string())
    }
}

/// The company name as stored and shown: one line without control, direction or zero-width
/// characters, at most [`MAX_COMPANY_NAME_CHARS`] characters, trimmed (security test 2026-11-17).
fn company_name_text(name: &str) -> String {
    crate::ot_assets::clean_text(name.trim(), MAX_COMPANY_NAME_CHARS)
}

/// Refuses an image of more than [`MAX_LOGO_PIXELS`] by its header, before it is decoded.
fn check_size(reader: ImageReader<Cursor<&[u8]>>) -> Result<(), String> {
    let (width, height) = reader.into_dimensions().map_err(|e| e.to_string())?;
    if u64::from(width) * u64::from(height) > MAX_LOGO_PIXELS {
        return Err(TOO_LARGE.into());
    }
    Ok(())
}

/// Decode, apply the EXIF orientation, and shrink to fit 600x600 (Pillow's thumbnail).
fn adapt(bytes: &[u8]) -> Result<DynamicImage, String> {
    let reader = || ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string());
    check_size(reader()?)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_LOGO_SIDE);
    limits.max_image_height = Some(MAX_LOGO_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    let mut limited = reader()?;
    limited.limits(limits);
    let mut decoder = limited.into_decoder().map_err(|e| e.to_string())?;
    let orientation = decoder.orientation().map_err(|e| e.to_string())?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(|e| e.to_string())?;
    image.apply_orientation(orientation);
    if !matches!(image, DynamicImage::ImageRgb8(_) | DynamicImage::ImageRgba8(_)) {
        image = DynamicImage::ImageRgba8(image.to_rgba8());
    }
    if image.width() > MAX_DIMENSION || image.height() > MAX_DIMENSION {
        image = image.resize(MAX_DIMENSION, MAX_DIMENSION, FilterType::Lanczos3);
    }
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_images_shrink_to_fit_keeping_ratio() {
        let mut png = Vec::new();
        DynamicImage::new_rgb8(1200, 300).write_to(&mut Cursor::new(&mut png), ImageFormat::Png).unwrap();
        let adapted = adapt(&png).unwrap();
        assert_eq!((adapted.width(), adapted.height()), (600, 150));
        assert!(adapt(b"not an image").is_err());
    }

    #[test]
    fn huge_images_are_refused_from_their_header() {
        use image::ImageEncoder;
        // 5000x5000 of one colour: a few KB of PNG that would decode to 100 MB
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new_with_quality(&mut png, image::codecs::png::CompressionType::Best, image::codecs::png::FilterType::NoFilter)
            .write_image(&vec![0u8; 5000 * 5000], 5000, 5000, image::ExtendedColorType::L8)
            .unwrap();
        assert!(png.len() < 200 * 1024, "{}", png.len());
        assert_eq!(adapt(&png).unwrap_err(), TOO_LARGE);
        let mut wide = Vec::new();
        DynamicImage::new_luma8(MAX_LOGO_SIDE + 1, 1).write_to(&mut Cursor::new(&mut wide), ImageFormat::Png).unwrap();
        assert!(adapt(&wide).is_err(), "a side over the decoder limit");
        let mut fits = Vec::new();
        DynamicImage::new_luma8(4096, 4096).write_to(&mut Cursor::new(&mut fits), ImageFormat::Png).unwrap();
        fn header(bytes: &[u8]) -> ImageReader<Cursor<&[u8]>> {
            ImageReader::new(Cursor::new(bytes)).with_guessed_format().unwrap()
        }
        assert_eq!(check_size(header(&fits)), Ok(()), "16 megapixels are accepted");
        assert_eq!(check_size(header(&png)).unwrap_err(), TOO_LARGE);
    }

    #[test]
    fn company_names_are_one_short_line() {
        assert_eq!(company_name_text("  Acme Città  "), "Acme Città");
        assert_eq!(company_name_text("Acme\u{202e}cod.exe\r\nX"), "Acmecod.exeX");
        assert_eq!(company_name_text(&"Ł".repeat(200_000)).chars().count(), MAX_COMPANY_NAME_CHARS);
        assert_eq!(company_name_text("\u{200b}\u{feff}"), "");
    }

    #[test]
    fn themes_hold_colours_only() {
        assert_eq!(parse_theme(br##"{"accent":"#12ab3C"}"##).unwrap().len(), 1);
        for (bad, code) in [
            (r#"{}"#, "empty"),
            (r##"{"accent":"red"}"##, "bad_colour"),
            (r##"{"accent":"#12345"}"##, "bad_colour"),
            (r##"{"accent":"#123456;}</style><script>"}"##, "bad_colour"),
            (r##"{"accent":"url(javascript:x)"}"##, "bad_colour"),
            (r##"{"font":"#123456"}"##, "unknown_key"),
            (r##"{"accent":1}"##, "bad_colour"),
            (r##"["#123456"]"##, "bad_json"),
        ] {
            assert_eq!(parse_theme(bad.as_bytes()).unwrap_err(), code, "{bad}");
        }
    }

    #[test]
    fn an_old_logo_moves_out_of_the_frontend_once() {
        let root = std::env::temp_dir().join(format!("omnia_branding_move_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let assets = root.join("frontend/assets");
        std::fs::create_dir_all(&assets).unwrap();
        std::fs::write(assets.join(CUSTOM_LOGO), b"png").unwrap();
        std::fs::write(assets.join("omnia_nexus_icon.png"), b"shipped").unwrap();
        let branding = Branding::new(&root, &root.join("frontend"));
        assert_eq!(std::fs::read(branding.dir().join(CUSTOM_LOGO)).unwrap(), b"png");
        assert!(!assets.join(CUSTOM_LOGO).exists());
        assert!(assets.join("omnia_nexus_icon.png").exists(), "shipped files stay");
        // a later start finds nothing to move and keeps the logo
        Branding::new(&root, &root.join("frontend"));
        assert_eq!(std::fs::read(root.join(DIR).join(CUSTOM_LOGO)).unwrap(), b"png");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn user_files_live_outside_the_update_payload() {
        use crate::updates::manifest::PAYLOAD_PATHS;
        // every folder where Omnia keeps what the user made or installed
        let user_dirs = [DIR, crate::packs::PACKS_DIR, crate::updates::rules_bundle::RULES_DATA_DIR, crate::updates::UPDATES_DIR];
        for dir in user_dirs {
            for payload in PAYLOAD_PATHS {
                let p = payload.trim_end_matches('/');
                assert!(dir != p && !dir.starts_with(&format!("{p}/")), "{dir} is inside the update payload {payload}");
            }
        }
    }
}
