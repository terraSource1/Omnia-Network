// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Syslog lines: RFC 5424 (`<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`), RFC 3164
//! (`<PRI>Mmm dd hh:mm:ss HOST TAG[PID]: MSG`) and the common RFC 3164 variant with an ISO
//! timestamp. Every field is attacker data: cleaned and capped (`super::clean`).

use super::{clean, MAX_FIELD_CHARS};

/// PRI when a sender leaves it out (RFC 3164 4.3.3: user.notice).
const DEFAULT_PRI: u16 = 13;
const MAX_PRI: u16 = 191;
const MAX_TAG_CHARS: usize = 48;

#[derive(Debug, Clone, PartialEq)]
pub struct SyslogLine {
    pub facility: u8,
    /// 0 emergency .. 7 debug
    pub severity: u8,
    /// The sender's time when it gave a full date (RFC 5424 / ISO), Unix seconds.
    pub event_ts: Option<f64>,
    pub host: String,
    pub app: String,
    pub message: String,
}

fn split_pri(text: &str) -> (u16, &str) {
    let Some(rest) = text.strip_prefix('<') else { return (DEFAULT_PRI, text) };
    let Some(end) = rest.find('>') else { return (DEFAULT_PRI, text) };
    let digits = &rest[..end];
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (DEFAULT_PRI, text);
    }
    match digits.parse::<u16>() {
        Ok(pri) if pri <= MAX_PRI => (pri, &rest[end + 1..]),
        _ => (DEFAULT_PRI, text),
    }
}

fn next_token(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(' ');
    match text.find(' ') {
        Some(i) => (&text[..i], &text[i + 1..]),
        None => (text, ""),
    }
}

fn nil(field: &str) -> &str {
    if field == "-" { "" } else { field }
}

fn iso_time(token: &str) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(token).ok().map(|t| t.timestamp_millis() as f64 / 1000.0)
}

/// Skips RFC 5424 structured data: "-" or one or more `[...]` elements (`\]` escapes).
fn skip_structured_data(text: &str) -> &str {
    let text = text.trim_start_matches(' ');
    if let Some(rest) = text.strip_prefix('-') {
        return rest;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while bytes.get(i) == Some(&b'[') {
        i += 1;
        let mut escaped = false;
        while let Some(&b) = bytes.get(i) {
            i += 1;
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b']' {
                break;
            }
        }
    }
    &text[i.min(text.len())..]
}

fn rfc5424(rest: &str, max_message: usize) -> (Option<f64>, String, String, String) {
    let (ts, rest) = next_token(rest);
    let (host, rest) = next_token(rest);
    let (app, rest) = next_token(rest);
    let (_procid, rest) = next_token(rest);
    let (_msgid, rest) = next_token(rest);
    let message = skip_structured_data(rest).trim_start_matches(' ').trim_start_matches('\u{feff}');
    (iso_time(nil(ts)), clean(nil(host), MAX_FIELD_CHARS), clean(nil(app), MAX_TAG_CHARS), clean(message, max_message))
}

/// `Mmm dd hh:mm:ss ` (day padded with a space or a zero).
fn bsd_timestamp(text: &str) -> Option<&str> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let head = text.get(..16).filter(|h| h.is_ascii())?;
    let b = head.as_bytes();
    let ok = MONTHS.contains(&&head[..3])
        && b[3] == b' '
        && (b[4] == b' ' || b[4].is_ascii_digit())
        && b[5].is_ascii_digit()
        && b[6] == b' '
        && b[9] == b':'
        && b[12] == b':'
        && b[15] == b' ';
    ok.then(|| &text[16..])
}

/// `TAG[PID]: message` or `TAG: message`; anything else is all message.
fn split_tag(text: &str) -> (&str, &str) {
    let end = text.find([':', '[', ' ']).unwrap_or(text.len());
    let tag = &text[..end];
    let valid = !tag.is_empty() && tag.len() <= MAX_TAG_CHARS && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b));
    if !valid {
        return ("", text);
    }
    let rest = &text[end..];
    let rest = match rest.strip_prefix('[') {
        Some(r) => match r.find(']') {
            Some(i) => &r[i + 1..],
            None => return ("", text),
        },
        None => rest,
    };
    match rest.strip_prefix(':') {
        Some(msg) => (tag, msg.trim_start_matches(' ')),
        None => ("", text),
    }
}

fn rfc3164(rest: &str, max_message: usize) -> (Option<f64>, String, String, String) {
    let (event_ts, after_ts) = match bsd_timestamp(rest) {
        Some(after) => (None, Some(after)),
        None => {
            let (token, after) = next_token(rest);
            match iso_time(token) {
                Some(ts) => (Some(ts), Some(after)),
                None => (None, None),
            }
        }
    };
    let Some(after_ts) = after_ts else {
        // no timestamp: no host either (RFC 3164 4.3.3), perhaps a tag
        let (tag, msg) = split_tag(rest);
        return (None, String::new(), clean(tag, MAX_TAG_CHARS), clean(msg, max_message));
    };
    let (host, after_host) = next_token(after_ts);
    let (tag, msg) = split_tag(after_host);
    (event_ts, clean(host, MAX_FIELD_CHARS), clean(tag, MAX_TAG_CHARS), clean(msg, max_message))
}

/// One datagram. None when there is nothing to keep (empty after cleaning).
pub fn parse(buf: &[u8], max_message: usize) -> Option<SyslogLine> {
    let text = String::from_utf8_lossy(buf);
    let text = text.trim_end_matches(['\n', '\r', '\0']);
    let (pri, rest) = split_pri(text);
    let (event_ts, host, app, message) = match rest.strip_prefix("1 ") {
        Some(r) => rfc5424(r, max_message),
        None => rfc3164(rest, max_message),
    };
    if message.is_empty() {
        return None;
    }
    Some(SyslogLine { facility: (pri / 8) as u8, severity: (pri % 8) as u8, event_ts, host, app, message })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3164_line() {
        let line = parse(b"<38>Nov  5 10:01:02 web01 sshd[4242]: Failed password for root from 203.0.113.9 port 51022 ssh2\n", 1024).unwrap();
        assert_eq!((line.facility, line.severity), (4, 6));
        assert_eq!((line.host.as_str(), line.app.as_str()), ("web01", "sshd"));
        assert_eq!(line.message, "Failed password for root from 203.0.113.9 port 51022 ssh2");
        assert_eq!(line.event_ts, None);
    }

    #[test]
    fn rfc5424_line_with_structured_data() {
        let raw = br#"<86>1 2026-11-05T10:01:02.5+01:00 fw01 sudo 99 - [meta x="a\]b"][o k="v"] pam_unix(sudo:auth): authentication failure; user=bob"#;
        let line = parse(raw, 1024).unwrap();
        assert_eq!((line.facility, line.severity), (10, 6));
        assert_eq!((line.host.as_str(), line.app.as_str()), ("fw01", "sudo"));
        assert!(line.message.starts_with("pam_unix(sudo:auth): authentication failure"), "{}", line.message);
        assert_eq!(line.event_ts, Some(1_793_869_262.5));
        let nil = parse(b"<13>1 - - - - - - hello", 1024).unwrap();
        assert_eq!((nil.host.as_str(), nil.app.as_str(), nil.message.as_str(), nil.event_ts), ("", "", "hello", None));
    }

    #[test]
    fn iso_variant_missing_pri_and_garbage() {
        let line = parse(b"<11>2026-11-05T10:00:00Z nas kernel: disk error", 1024).unwrap();
        assert_eq!((line.host.as_str(), line.app.as_str(), line.message.as_str()), ("nas", "kernel", "disk error"));
        let plain = parse(b"just text from a device", 1024).unwrap();
        assert_eq!((plain.facility, plain.severity, plain.host.as_str()), (1, 5, ""));
        assert_eq!(plain.message, "just text from a device");
        assert!(parse(b"<13>", 1024).is_none());
        assert!(parse(b"<999>x", 1024).unwrap().message.starts_with("<999>"));
        // hostile bytes: no panic, controls removed, capped
        let mut evil = b"<13>Nov  5 10:00:00 h app: ".to_vec();
        evil.extend_from_slice(&[0x1b, b'[', b'2', b'J', 0xff, 0xfe]);
        evil.extend(std::iter::repeat_n(b'A', 5000));
        let line = parse(&evil, 64).unwrap();
        assert!(!line.message.contains('\u{1b}') && line.message.chars().count() == 64);
        let raw: &[u8] = b"<86>1 2026-11-05T10:01:02Z h a p m [x y=\"\\]";
        for cut in 0..=raw.len() {
            let _ = parse(&raw[..cut], 1024);
        }
    }
}
