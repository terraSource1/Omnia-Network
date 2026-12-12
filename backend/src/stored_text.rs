// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Fixed texts older code stores in the database in German or Italian (an unknown vendor, the
//! cause of a network drop), in English for answers read by software such as the MCP server.
//! Rows are never rewritten and the recorded API answers keep the stored text; the web interface
//! translates the same values with `frontend/js/stored_values.js`. Anything else is unchanged.

use std::borrow::Cow;

/// Whole stored texts and their English.
const EXACT: [(&str, &str); 9] = [
    ("Unbekannt", "Unknown"),
    ("Unbekanntes Gerät", "Unknown device"),
    ("Unbekannter Hersteller", "Unknown vendor"),
    ("sconosciuto", "Unknown"),
    ("Voll einsatzbereit", "Fully operational"),
    ("Prüfung empfohlen", "Check recommended"),
    ("Hardware-Austausch / Reparatur erforderlich", "Hardware replacement / repair needed"),
    ("📱 Mobilgerät: Standby / Normaler Ruhemodus (Energiesparen)", "📱 Mobile device: standby / normal sleep mode (power saving)"),
    ("🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)", "🔌 ICMP ping timeout (network connection lost)"),
];

/// The English of a stored fixed text; any other text is returned as it is.
pub fn english(text: &str) -> Cow<'_, str> {
    if let Some((_, en)) = EXACT.iter().find(|(stored, _)| *stored == text) {
        return Cow::Borrowed(en);
    }
    if text == "Timeout Ping" {
        return Cow::Borrowed(EXACT[8].1);
    }
    if let Some(ip) = between(text, "Unbekanntes Gerät (", ")") {
        return Cow::Owned(format!("Unknown device ({ip})"));
    }
    if let Some(count) = between(text, "⚡ Instabile LAN-Verbindung: ", " Wechsel in 5 Min (Kabel / Switch prüfen)") {
        return Cow::Owned(format!("⚡ Unstable LAN connection: {count} changes in 5 minutes (check cable / switch)"));
    }
    if let Some(ap) = between(text, "🚨 Kaskadierender Ausfall: Access Point '", "' überlastet / gestört") {
        return Cow::Owned(format!("🚨 Cascading failure: access point '{ap}' overloaded / faulty"));
    }
    if let Some(ip) = between(text, "🚨 Causa Caduta Rete: Conflitto IP con Gateway (", ")") {
        return Cow::Owned(format!("🚨 Cause of the drop: IP conflict with the gateway ({ip})"));
    }
    if let Some(rest) = text.strip_prefix("⚠️ Conflitto IP: MAC ") {
        if let Some((mac, ip)) = rest.split_once(" contende l'indirizzo ") {
            let mac = if mac == "sconosciuto" { "Unknown" } else { mac };
            return Cow::Owned(format!("⚠️ IP conflict: MAC {mac} claims the address {ip}"));
        }
    }
    Cow::Borrowed(text)
}

/// The part of `text` between a fixed prefix and suffix, when both match.
fn between<'a>(text: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    text.strip_prefix(prefix)?.strip_suffix(suffix)
}

#[cfg(test)]
mod tests {
    use super::english;

    #[test]
    fn stored_german_and_italian_texts_read_in_english() {
        assert_eq!(english("Unbekannt"), "Unknown");
        assert_eq!(english("Unbekanntes Gerät (192.0.2.7)"), "Unknown device (192.0.2.7)");
        assert_eq!(english("🔌 ICMP Ping Timeout (Netzwerkverbindung unterbrochen)"), "🔌 ICMP ping timeout (network connection lost)");
        assert_eq!(english("Timeout Ping"), "🔌 ICMP ping timeout (network connection lost)");
        assert_eq!(
            english("⚡ Instabile LAN-Verbindung: 9 Wechsel in 5 Min (Kabel / Switch prüfen)"),
            "⚡ Unstable LAN connection: 9 changes in 5 minutes (check cable / switch)"
        );
        assert_eq!(english("🚨 Kaskadierender Ausfall: Access Point 'AP-WLAN' überlastet / gestört"), "🚨 Cascading failure: access point 'AP-WLAN' overloaded / faulty");
        assert_eq!(english("⚠️ Conflitto IP: MAC sconosciuto contende l'indirizzo 10.0.0.7"), "⚠️ IP conflict: MAC Unknown claims the address 10.0.0.7");
        assert_eq!(english("🚨 Causa Caduta Rete: Conflitto IP con Gateway (10.0.0.1)"), "🚨 Cause of the drop: IP conflict with the gateway (10.0.0.1)");
    }

    #[test]
    fn any_other_text_is_left_alone() {
        for text in ["", "iPhone", "Unbekannt-ish", "ARRIS Group, Inc.", "Unbekanntes Gerät (", "⚡ Instabile LAN-Verbindung: 3"] {
            assert_eq!(english(text), text);
        }
    }
}
