// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows Store (MSIX / AppX) packages (session 19b): pure parsing of a package full name and of
//! the registry values next to it, tested on plain strings. `win::software` reads the names from
//! the registry and sends them with kind `store`.
//!
//! A package full name is `Name_Version_Architecture_ResourceId_PublisherId`, e.g.
//! `Microsoft.WindowsCalculator_11.2307.4.0_x64__8wekyb3d8bbwe` (empty resource id) or a bundle
//! `Microsoft.WindowsStore_22305.1401.6.0_neutral_~_8wekyb3d8bbwe`. Kept: main packages and
//! bundles. Skipped: resource packages (a resource id such as `split.scale-125`) and framework
//! packages other apps run on (VCLibs, .NET Native, UI.Xaml, Windows App Runtime...).

use crate::protocol::Software;

pub const KIND: &str = "store";
/// Framework and runtime packages, matched anywhere in the package name (case-insensitive).
const FRAMEWORKS: [&str; 8] =
    ["vclibs", ".net.native", "ui.xaml", "windowsappruntime", "winappruntime", "services.store.engagement", "directxruntime", "advertising.xaml"];
/// Publisher ids (hash of the signing certificate) of Microsoft's own packages.
const KNOWN_PUBLISHERS: [(&str, &str); 2] = [("8wekyb3d8bbwe", "Microsoft Corporation"), ("cw5n1h2txyewy", "Microsoft Windows")];
const ARCHES: [&str; 5] = ["x86", "x64", "arm", "arm64", "neutral"];
const NAME_MAX: usize = 50;
const TEXT_MAX: usize = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub resource_id: String,
    pub publisher_id: String,
}

fn version_ok(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The parts of a package full name, None when it is not one.
pub fn parse_full_name(full: &str) -> Option<Package> {
    let parts: Vec<&str> = full.trim().split('_').collect();
    let [name, version, arch, resource_id, publisher_id] = parts[..] else { return None };
    let name_ok = !name.is_empty() && name.len() <= NAME_MAX && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let publisher_ok = publisher_id.len() == 13 && publisher_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !name_ok || !version_ok(version) || !ARCHES.contains(&arch.to_ascii_lowercase().as_str()) || !publisher_ok {
        return None;
    }
    Some(Package { name: name.into(), version: version.into(), resource_id: resource_id.into(), publisher_id: publisher_id.into() })
}

/// Whether the package is an app a user installed or got with Windows (not a resource or a framework).
pub fn is_app(p: &Package) -> bool {
    let lower = p.name.to_ascii_lowercase();
    (p.resource_id.is_empty() || p.resource_id == "~") && !FRAMEWORKS.iter().any(|f| lower.contains(f))
}

fn clean(text: &str) -> Option<String> {
    let t: String = text.chars().filter(|c| !c.is_control()).take(TEXT_MAX).collect();
    let t = t.trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// A readable display name: not an indirect resource string (`@{...}`, `ms-resource:...`).
pub fn display_name(raw: Option<&str>) -> Option<String> {
    let text = clean(raw?)?;
    (!text.starts_with('@') && !text.to_ascii_lowercase().contains("ms-resource:")).then_some(text)
}

/// The publisher's name: the organisation (`O=`) or common name (`CN=`) of a certificate subject,
/// a known publisher id, else the first part of the package name (`SpotifyAB.SpotifyMusic`).
pub fn publisher(raw: Option<&str>, p: &Package) -> String {
    if let Some(subject) = raw.and_then(clean) {
        let field = |key: &str| subject.split(',').map(str::trim).find_map(|part| part.strip_prefix(key)).and_then(|v| clean(v.trim_matches('"')));
        if let Some(name) = field("O=").or_else(|| field("CN=")) {
            return name;
        }
        if !subject.contains('=') {
            return subject;
        }
    }
    if let Some((_, name)) = KNOWN_PUBLISHERS.iter().find(|(id, _)| *id == p.publisher_id) {
        return (*name).to_string();
    }
    p.name.split('.').next().filter(|first| *first != p.name).unwrap_or("").to_string()
}

/// One Store app as sent to the server, or None for what is skipped.
pub fn software(full_name: &str, display: Option<&str>, publisher_raw: Option<&str>) -> Option<Software> {
    let p = parse_full_name(full_name)?;
    if !is_app(&p) {
        return None;
    }
    Some(Software {
        name: display_name(display).unwrap_or_else(|| p.name.clone()),
        version: p.version.clone(),
        publisher: publisher(publisher_raw, &p),
        kind: KIND.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_names_are_parsed() {
        let p = parse_full_name("Microsoft.WindowsCalculator_11.2307.4.0_x64__8wekyb3d8bbwe").unwrap();
        assert_eq!((p.name.as_str(), p.version.as_str(), p.resource_id.as_str()), ("Microsoft.WindowsCalculator", "11.2307.4.0", ""));
        assert!(is_app(&p));
        let bundle = parse_full_name("Microsoft.WindowsStore_22305.1401.6.0_neutral_~_8wekyb3d8bbwe").unwrap();
        assert!(is_app(&bundle), "a bundle is the app");
        for bad in ["", "Microsoft.WindowsCalculator", "A_1.0_x64__8wekyb3d8bbwe", "A_1.0.0.0_mips__8wekyb3d8bbwe", "A_1.0.0.0_x64__short", "A b_1.0.0.0_x64__8wekyb3d8bbwe"] {
            assert!(parse_full_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn resources_and_frameworks_are_skipped() {
        assert!(software("Microsoft.WindowsCalculator_11.2307.4.0_neutral_split.scale-125_8wekyb3d8bbwe", None, None).is_none());
        assert!(software("Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe", None, None).is_none());
        assert!(software("Microsoft.NET.Native.Framework.2.2_2.2.29512.0_x64__8wekyb3d8bbwe", None, None).is_none());
        assert!(software("Microsoft.NET.Native.Runtime.2.2_2.2.28604.0_x64__8wekyb3d8bbwe", None, None).is_none());
        assert!(software("Microsoft.UI.Xaml.2.8_8.2310.30001.0_x64__8wekyb3d8bbwe", None, None).is_none());
        assert!(software("Microsoft.WindowsAppRuntime.1.4_4000.1082.2259.0_x64__8wekyb3d8bbwe", None, None).is_none());
    }

    #[test]
    fn name_version_and_publisher() {
        let s = software("SpotifyAB.SpotifyMusic_1.226.1153.0_x64__zpdnekdrzrea0", Some("Spotify Music"), None).unwrap();
        assert_eq!((s.name.as_str(), s.version.as_str(), s.publisher.as_str(), s.kind.as_str()), ("Spotify Music", "1.226.1153.0", "SpotifyAB", "store"));
        // an indirect display name is not readable: the package name stays
        let s = software("Microsoft.WindowsCalculator_11.2307.4.0_x64__8wekyb3d8bbwe", Some("@{Microsoft.WindowsCalculator?ms-resource://x}"), None).unwrap();
        assert_eq!((s.name.as_str(), s.publisher.as_str()), ("Microsoft.WindowsCalculator", "Microsoft Corporation"));
        let s = software("5319275A.WhatsAppDesktop_2.2348.4.0_x64__cv1g1gvanyjgm", Some("WhatsApp"), Some("CN=24803D75-212C-471A-BC57-9EF86AB91435, O=WhatsApp Inc., C=US")).unwrap();
        assert_eq!(s.publisher, "WhatsApp Inc.");
        assert_eq!(publisher(Some("CN=Mozilla Corporation"), &parse_full_name("Mozilla.Firefox_120.0.1.0_x64__n80bbvh6b1yt2").unwrap()), "Mozilla Corporation");
        assert_eq!(publisher(None, &parse_full_name("Single_1.0.0.0_x64__n80bbvh6b1yt2").unwrap()), "");
    }
}
