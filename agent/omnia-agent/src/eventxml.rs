// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reads the fields Omnia needs from a rendered Windows event (EvtRenderEventXml), without an XML
//! library: provider, event id, record id, time, computer and the named `<Data>` values (capped).
//! Platform-independent so it is tested on Linux; the Event Log calls are in `win::eventlog`.

use crate::protocol::LogEvent;
use std::net::IpAddr;
use std::str::FromStr;

const MAX_FIELDS: usize = 24;
const FIELD_MAX: usize = 256;

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let to = text[from..].find(end)? + from;
    Some(&text[from..to])
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    between(tag, &format!("{name}='"), "'").or_else(|| between(tag, &format!("{name}=\""), "\""))
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn cut(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(FIELD_MAX).collect()
}

/// `2026-11-05T10:20:30.1234567Z` → Unix seconds.
pub fn parse_system_time(text: &str) -> Option<f64> {
    let (date, time) = text.trim_end_matches('Z').split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let mut t = hms.split(':').map(|p| p.parse::<i64>().ok());
    let (h, min, s) = (t.next()??, t.next()??, t.next()??);
    // days from civil (Howard Hinnant's algorithm)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let fraction = format!("0.{frac}").parse::<f64>().unwrap_or(0.0);
    Some((days * 86_400 + h * 3600 + min * 60 + s) as f64 + fraction)
}

/// The event as Omnia's `/api/endpoint/logs` expects it, with its record id (for the cursor).
pub fn parse_event(xml: &str, channel: &str) -> Option<(u64, LogEvent)> {
    let system = between(xml, "<System>", "</System>")?;
    let event_id: u32 = between(system, "<EventID", "</EventID>").and_then(|s| s.rsplit('>').next()).and_then(|s| s.trim().parse().ok())?;
    let record: u64 = between(system, "<EventRecordID>", "</EventRecordID>").and_then(|s| s.trim().parse().ok())?;
    let time = between(system, "<TimeCreated", "/>").and_then(|t| attribute(t, "SystemTime")).and_then(parse_system_time).unwrap_or(0.0);
    let provider = between(system, "<Provider", ">").and_then(|t| attribute(t, "Name")).map(cut).unwrap_or_default();
    let computer = between(system, "<Computer>", "</Computer>").map(|c| cut(&unescape(c))).unwrap_or_default();
    let mut fields = serde_json::Map::new();
    fields.insert("channel".into(), channel.into());
    fields.insert("provider".into(), provider.clone().into());
    fields.insert("computer".into(), computer.into());
    if let Some(data) = between(xml, "<EventData>", "</EventData>") {
        for part in data.split("<Data ").skip(1).take(MAX_FIELDS) {
            let Some(name) = attribute(part, "Name") else { continue };
            let value = part.split_once('>').and_then(|(_, rest)| rest.split("</Data>").next()).unwrap_or("");
            fields.insert(cut(name), cut(&unescape(value)).into());
        }
    }
    let message = format!("{provider} event {event_id}");
    Some((record, LogEvent { source: format!("windows:{channel}"), event_id, time, message, fields }))
}

/// Returns whether to forward the event. Successful logons are forwarded only
/// for RemoteInteractive or NetworkCleartext logons with a valid, non-local
/// source address (neither loopback nor unspecified).
pub fn is_forwarded(event: &LogEvent) -> bool {
    const SUCCESSFUL_LOGON: u32 = 4624;
    const REMOTE_INTERACTIVE: &str = "10";
    const NETWORK_CLEARTEXT: &str = "8";

    if event.event_id != SUCCESSFUL_LOGON {
        return true;
    }

    let logon_type = event.fields.get("LogonType").and_then(serde_json::Value::as_str);
    if !matches!(logon_type, Some(REMOTE_INTERACTIVE | NETWORK_CLEARTEXT)) {
        return false;
    }

    let Some(address) = event.fields.get("IpAddress").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let Ok(address) = IpAddr::from_str(address) else {
        return false;
    };

    let address = address.to_canonical();
    !address.is_loopback() && !address.is_unspecified()
}

/// The record id to read after in a log: the stored cursor, or 0 (from the start) when the log's
/// newest record is below it, which happens when the log was cleared. Without a cursor the first
/// run reads the last hour; when the newest record cannot be read the cursor is kept.
pub fn cursor_after(stored: Option<u64>, newest: Option<u64>) -> Option<u64> {
    match (stored, newest) {
        (Some(stored), Some(newest)) if newest < stored => Some(0),
        _ => stored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cleared_log_is_read_again_from_the_start() {
        assert_eq!(cursor_after(Some(80_000), Some(3)), Some(0), "cleared: newest record below the cursor");
        assert_eq!(cursor_after(Some(80_000), Some(80_000)), Some(80_000), "nothing new");
        assert_eq!(cursor_after(Some(80_000), Some(80_010)), Some(80_000));
        assert_eq!(cursor_after(Some(80_000), None), Some(80_000), "newest unknown: cursor kept");
        assert_eq!(cursor_after(None, Some(3)), None, "first run: the last hour");
    }

    const FAILED_LOGON: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{x}'/><EventID>4625</EventID><Version>0</Version><TimeCreated SystemTime='2026-11-05T10:20:30.5000000Z'/><EventRecordID>81234</EventRecordID><Channel>Security</Channel><Computer>PC-01.lan</Computer></System><EventData><Data Name='TargetUserName'>admin&lt;script&gt;</Data><Data Name='IpAddress'>10.0.0.66</Data><Data Name='LogonType'>3</Data></EventData></Event>";

    #[test]
    fn a_failed_logon_is_read_with_its_fields() {
        let (record, e) = parse_event(FAILED_LOGON, "Security").unwrap();
        assert_eq!(record, 81234);
        assert_eq!(e.event_id, 4625);
        assert_eq!(e.source, "windows:Security");
        assert_eq!(e.fields["IpAddress"], "10.0.0.66");
        assert_eq!(e.fields["TargetUserName"], "admin<script>", "raw text: the server escapes it");
        assert_eq!(e.fields["computer"], "PC-01.lan");
        assert_eq!(e.time, 1_793_874_030.5);
    }

    #[test]
    fn qualifiers_and_broken_events() {
        let with_qualifiers = FAILED_LOGON.replace("<EventID>4625</EventID>", "<EventID Qualifiers='16384'>7045</EventID>");
        assert_eq!(parse_event(&with_qualifiers, "System").unwrap().1.event_id, 7045);
        assert!(parse_event("<Event><System></System></Event>", "System").is_none());
        assert!(parse_event("garbage", "System").is_none());
        assert_eq!(parse_system_time("1970-01-01T00:00:00Z"), Some(0.0));
        assert_eq!(parse_system_time("2000-03-01T00:00:00.000Z"), Some(951_868_800.0));
    }

    fn logon_event(event_id: u32, logon_type: Option<&str>, ip_address: &str) -> LogEvent {
        let mut fields = serde_json::Map::new();
        if let Some(logon_type) = logon_type {
            fields.insert("LogonType".into(), logon_type.into());
        }
        fields.insert("IpAddress".into(), ip_address.into());

        LogEvent {
            source: "windows:Security".into(),
            event_id,
            time: 0.0,
            message: String::new(),
            fields,
        }
    }

    #[test]
    fn forwards_remote_successful_logons_and_leaves_failed_logons_unfiltered() {
        let events = [
            logon_event(4624, Some("10"), "198.51.100.20"),
            logon_event(4624, Some("8"), "2001:db8::20"),
            logon_event(4625, Some("3"), "10.0.0.66"),
        ];

        for event in events {
            let forwarded = is_forwarded(&event);

            assert!(forwarded, "event {} with fields {:?}", event.event_id, event.fields);
        }
    }

    #[test]
    fn rejects_successful_logons_without_an_allowed_type_or_source_address() {
        let cases = [
            (Some("3"), "198.51.100.20"),
            (Some("2"), "198.51.100.20"),
            (Some("10"), "-"),
            (Some("10"), "127.0.0.1"),
            (Some("10"), "127.255.255.254"),
            (Some("10"), "::1"),
            (Some("10"), "::ffff:127.0.0.1"),
            (Some("10"), "0.0.0.0"),
            (Some("10"), "::"),
            (None, "198.51.100.20"),
        ];

        for (logon_type, ip_address) in cases {
            let event = logon_event(4624, logon_type, ip_address);

            let forwarded = is_forwarded(&event);

            assert!(!forwarded, "logon type {logon_type:?}, IP address {ip_address}");
        }
    }
}
