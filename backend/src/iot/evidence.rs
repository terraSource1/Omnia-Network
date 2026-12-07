// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What a probe may store about a device: the sources, the keys and the caps. Every value comes from
//! the device itself (attacker data), so it goes through `clean` before it is stored.

/// Most rows kept per device in `iot_observations`.
pub const MAX_ROWS_PER_DEVICE: i64 = 64;
/// Longest stored value, in characters.
pub const MAX_VALUE_CHARS: usize = 512;

pub const SSDP: &str = "ssdp";
pub const UPNP: &str = "upnp";
pub const MDNS: &str = "mdns";
pub const HTTP: &str = "http";
pub const TLS: &str = "tls";
pub const PORTS: &str = "ports";
/// The DICOM verification of the gentle identification (session 19e, `sensitive_networks::gentle`).
pub const DICOM: &str = "dicom";
pub const SOURCES: [&str; 7] = [SSDP, UPNP, MDNS, HTTP, TLS, PORTS, DICOM];

/// The keys each source may write. Ports are written as `port.<n>` = `open` (see `is_known_key`).
pub const KEYS: &[(&str, &[&str])] = &[
    (SSDP, &["server", "st", "usn", "location"]),
    (
        UPNP,
        &[
            "manufacturer",
            "model_name",
            "model_number",
            "model_description",
            "device_type",
            "friendly_name",
            "serial_hash",
            "firmware",
        ],
    ),
    (MDNS, &["service", "instance", "md", "model", "fn", "manufacturer", "ty", "fv", "rpvr"]),
    (HTTP, &["server", "title"]),
    (TLS, &["subject_cn", "subject_o", "issuer_o"]),
    (DICOM, &["verification", "ae_title", "implementation_class_uid", "implementation_version"]),
];

/// The TCP ports the probe tries (connect only, 1 s).
pub const PROBE_PORTS: [u16; 14] = [23, 2323, 554, 1883, 8883, 5000, 7547, 8008, 8009, 49152, 9100, 80, 443, 8080];

/// True when `source`/`key` is one a probe may store.
pub fn is_known_key(source: &str, key: &str) -> bool {
    if source == PORTS {
        return key.strip_prefix("port.").and_then(|n| n.parse::<u16>().ok()).is_some_and(|n| PROBE_PORTS.contains(&n));
    }
    KEYS.iter().any(|(s, keys)| *s == source && keys.contains(&key))
}

/// Control characters (newlines included), bidi overrides and zero-width characters.
fn unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// A device-supplied value made safe to store: one line, unsafe characters removed, spaces collapsed,
/// cut to `MAX_VALUE_CHARS`. HTML escaping still happens where it is rendered.
pub fn clean(raw: &str) -> String {
    let spaced: String = raw.chars().map(|c| if unsafe_char(c) { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(MAX_VALUE_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_control_and_bidi_and_caps_length() {
        assert_eq!(clean("Fridge\u{202E}evil\nline\t2"), "Fridge evil line 2");
        assert_eq!(clean(&"x".repeat(2000)).chars().count(), MAX_VALUE_CHARS);
        assert_eq!(clean("  \u{200B} "), "");
    }

    #[test]
    fn known_keys_only() {
        assert!(is_known_key(UPNP, "model_name"));
        assert!(is_known_key(PORTS, "port.7547"));
        assert!(!is_known_key(PORTS, "port.22"));
        assert!(!is_known_key(HTTP, "cookie"));
        assert!(!is_known_key("dns", "server"));
    }
}
