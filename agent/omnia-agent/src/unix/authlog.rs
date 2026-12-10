// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Login and privilege lines (sshd, sudo, su) for `POST /api/endpoint/logs`, in the shape the
//! server's Linux rules read: `{"source": "sshd", "time": ..., "message": "Failed password for
//! ..."}` (no event id; the server matches by source and text and takes the address from it).
//!
//! - Linux with systemd: `journalctl -o json` filtered on the identifiers, continued from a stored
//!   cursor (the first run reads the last hour).
//! - Linux without journald: `/var/log/auth.log` (Debian) or `/var/log/secure` (RHEL), continued
//!   from a stored inode and offset (the first run reads the last 64 KiB; rotation restarts at 0).
//! - macOS: `log show --style ndjson --last 11m` with a fixed predicate, every 10 minutes, lines
//!   newer than the last timestamp seen (limited: the unified log keeps little auth detail).
//!
//! Only lines from the fixed programs that contain one of the fixed phrases are sent. Read only.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

const CURSOR_FILE: &str = "authlog.cursor.json";
/// Programs whose lines are read.
pub const PROGRAMS: [&str; 4] = ["sshd", "sshd-session", "sudo", "su"];
/// Phrases that make a line worth sending (failures first, then successful logins).
const PHRASES: [&str; 6] = ["Failed password", "Invalid user", "authentication failure", "incorrect password attempt", "Accepted password", "Accepted publickey"];
/// Lines per read at most (the next read continues after the last one).
pub const MAX_LINES: usize = 500;
const MESSAGE_MAX: usize = 1024;
/// Output read per command / file read at most.
const MAX_READ_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "linux")]
const FILE_FIRST_READ: u64 = 64 * 1024;
const MAX_CURSOR_CHARS: usize = 512;

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Cursor {
    /// journald `__CURSOR` of the last entry read.
    pub journal: Option<String>,
    /// Text log file read last, its inode and the offset reached.
    pub file: String,
    pub inode: u64,
    pub offset: u64,
    /// macOS: `timestamp` of the newest line sent.
    pub macos_last: String,
}

impl Cursor {
    pub fn load(dir: &Path) -> Cursor {
        std::fs::read(dir.join(CURSOR_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn store(&self, dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        crate::config::write_private(&dir.join(CURSOR_FILE), &bytes)
    }
}

fn wanted(program: &str, message: &str) -> bool {
    PROGRAMS.contains(&program) && PHRASES.iter().any(|p| message.contains(p))
}

fn event(program: &str, time: Option<Value>, message: &str) -> Value {
    let message: String = message.chars().filter(|c| !c.is_control()).take(MESSAGE_MAX).collect();
    let mut e = json!({ "source": program, "message": message, "fields": {} });
    if let Some(t) = time {
        e["time"] = t;
    }
    e
}

/// A string or, for non-UTF-8 text, journald's array of bytes.
fn journal_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(bytes) => Some(String::from_utf8_lossy(&bytes.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect::<Vec<u8>>()).into_owned()),
        _ => None,
    }
}

/// `journalctl -o json` output (one object per line): the wanted events and the cursor of the
/// last complete entry read (at most `MAX_LINES` entries; a cut-off last line is ignored).
pub fn parse_journal(text: &str) -> (Vec<Value>, Option<String>) {
    let mut events = Vec::new();
    let mut cursor = None;
    for line in text.lines().take(MAX_LINES) {
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(line) else { continue };
        if let Some(c) = o.get("__CURSOR").and_then(Value::as_str).filter(|c| valid_cursor(c)) {
            cursor = Some(c.to_string());
        }
        let program = o.get("SYSLOG_IDENTIFIER").and_then(journal_text).unwrap_or_default();
        let Some(message) = o.get("MESSAGE").and_then(journal_text) else { continue };
        if !wanted(&program, &message) {
            continue;
        }
        let time = o.get("__REALTIME_TIMESTAMP").and_then(Value::as_str).and_then(|t| t.parse::<u64>().ok()).map(|us| json!(us as f64 / 1_000_000.0));
        events.push(event(&program, time, &message));
    }
    (events, cursor)
}

/// A cursor goes back into an argument: printable ASCII only, capped.
fn valid_cursor(c: &str) -> bool {
    !c.is_empty() && c.len() <= MAX_CURSOR_CHARS && c.bytes().all(|b| b.is_ascii_graphic())
}

/// One syslog line: `Nov  5 10:01:02 host sshd[12]: text` or
/// `2026-11-05T10:01:02.123456+01:00 host sshd[12]: text`. The RFC 3339 time is passed on (the
/// server parses it); the old format has no year or zone, so the server's receive time is used.
pub fn parse_syslog_line(line: &str) -> Option<Value> {
    let (head, message) = line.split_once(": ")?;
    let words: Vec<&str> = head.split_whitespace().collect();
    let tag = *words.last()?;
    let program = tag.split('[').next().unwrap_or(tag);
    if !wanted(program, message) {
        return None;
    }
    let first = words.first()?;
    let time = (first.len() >= 20 && first.as_bytes()[4] == b'-' && first.contains('T')).then(|| json!(first));
    Some(event(program, time, message))
}

/// `log show --style ndjson` output: wanted events newer than `after` and the newest timestamp.
/// macOS writes `2026-11-05 10:01:02.123456+0100`; it is sent as RFC 3339.
pub fn parse_macos(text: &str, after: &str) -> (Vec<Value>, Option<String>) {
    let mut events = Vec::new();
    let mut newest: Option<String> = None;
    for line in text.lines() {
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(line) else { continue };
        let (Some(ts), Some(message)) = (o.get("timestamp").and_then(Value::as_str), o.get("eventMessage").and_then(Value::as_str)) else { continue };
        if ts.len() > 40 || ts <= after {
            continue;
        }
        if newest.as_deref().is_none_or(|n| ts > n) {
            newest = Some(ts.to_string());
        }
        let program = o.get("processImagePath").and_then(Value::as_str).and_then(|p| p.rsplit('/').next()).unwrap_or("");
        if !wanted(program, message) || events.len() >= MAX_LINES {
            continue;
        }
        events.push(event(program, macos_time(ts).map(Value::from), message));
    }
    (events, newest)
}

/// `2026-11-05 10:01:02.123456+0100` → `2026-11-05T10:01:02.123456+01:00`.
fn macos_time(ts: &str) -> Option<String> {
    let (date, rest) = ts.split_once(' ')?;
    let split = rest.rfind(['+', '-'])?;
    let (time, zone) = rest.split_at(split);
    (zone.len() == 5 && date.len() == 10).then(|| format!("{date}T{time}{}:{}", &zone[..3], &zone[3..]))
}

/// New lines of a text log from `offset` (complete lines only): the events and the new offset.
/// `first` (no cursor yet) skips the partial first line of the tail it starts in.
pub fn parse_file_chunk(chunk: &[u8], offset: u64, first: bool) -> (Vec<Value>, u64) {
    let Some(end) = chunk.iter().rposition(|b| *b == b'\n') else { return (Vec::new(), offset) };
    let text = String::from_utf8_lossy(&chunk[..=end]);
    let skip = usize::from(first);
    let events = text.lines().skip(skip).filter_map(parse_syslog_line).take(MAX_LINES).collect();
    (events, offset + end as u64 + 1)
}

#[cfg(target_os = "linux")]
pub fn read_new(cursor: &mut Cursor) -> Result<Vec<Value>, String> {
    if Path::new("/run/systemd/journal").is_dir() {
        if let Some(journalctl) = crate::exec::find_program("journalctl") {
            return read_journal(&journalctl, cursor);
        }
    }
    read_file(cursor)
}

#[cfg(target_os = "linux")]
fn read_journal(journalctl: &Path, cursor: &mut Cursor) -> Result<Vec<Value>, String> {
    let position = match cursor.journal.as_deref() {
        Some(c) => format!("--after-cursor={c}"),
        None => "--since=-1h".to_string(),
    };
    let mut args = vec!["--no-pager", "-q", "-o", "json", position.as_str()];
    let matches: Vec<String> = PROGRAMS.iter().map(|p| format!("SYSLOG_IDENTIFIER={p}")).collect();
    args.extend(matches.iter().map(String::as_str));
    let out = crate::exec::run(journalctl, &args, crate::exec::TIMEOUT, MAX_READ_BYTES)?;
    if !out.success && !out.truncated {
        // a cursor the journal no longer knows (rotated away): start again from the last hour
        cursor.journal = None;
        return Err("journalctl failed".into());
    }
    let (events, last) = parse_journal(&String::from_utf8_lossy(&out.stdout));
    if last.is_some() {
        cursor.journal = last;
    }
    Ok(events)
}

#[cfg(target_os = "linux")]
fn read_file(cursor: &mut Cursor) -> Result<Vec<Value>, String> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    let path = ["/var/log/auth.log", "/var/log/secure"].into_iter().find(|p| Path::new(p).is_file()).ok_or("no auth log")?;
    let mut file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let first = cursor.file != path || cursor.inode == 0;
    let start = if first {
        meta.len().saturating_sub(FILE_FIRST_READ)
    } else if cursor.inode != meta.ino() || meta.len() < cursor.offset {
        0
    } else {
        cursor.offset
    };
    file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut chunk = Vec::new();
    file.take(MAX_READ_BYTES as u64).read_to_end(&mut chunk).map_err(|e| e.to_string())?;
    let (events, offset) = parse_file_chunk(&chunk, start, first && start > 0);
    *cursor = Cursor { file: path.to_string(), inode: meta.ino(), offset, ..Cursor::default() };
    Ok(events)
}

#[cfg(target_os = "macos")]
pub fn read_new(cursor: &mut Cursor) -> Result<Vec<Value>, String> {
    const PREDICATE: &str = "(process == \"sshd\" OR process == \"sshd-session\" OR process == \"sudo\" OR process == \"su\") AND \
        (eventMessage CONTAINS \"Failed password\" OR eventMessage CONTAINS \"Invalid user\" OR eventMessage CONTAINS \"authentication failure\" \
        OR eventMessage CONTAINS \"incorrect password attempt\" OR eventMessage CONTAINS \"Accepted\")";
    let log = crate::exec::find_program("log").ok_or("log not found")?;
    let out = crate::exec::run(&log, &["show", "--style", "ndjson", "--last", "11m", "--predicate", PREDICATE], crate::exec::TIMEOUT, MAX_READ_BYTES)?;
    let (events, newest) = parse_macos(&String::from_utf8_lossy(&out.stdout), &cursor.macos_last);
    if let Some(n) = newest {
        cursor.macos_last = n;
    }
    Ok(events)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn read_new(_: &mut Cursor) -> Result<Vec<Value>, String> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_entries_are_filtered_and_the_cursor_advances() {
        let text = concat!(
            r#"{"__CURSOR":"s=a;i=1","__REALTIME_TIMESTAMP":"1793874030500000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for root from 203.0.113.9 port 2 ssh2"}"#, "\n",
            r#"{"__CURSOR":"s=a;i=2","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Connection closed by 10.0.0.1"}"#, "\n",
            r#"{"__CURSOR":"s=a;i=3","SYSLOG_IDENTIFIER":"sudo","MESSAGE":[112,97,109,58,32,97,117,116,104,101,110,116,105,99,97,116,105,111,110,32,102,97,105,108,117,114,101]}"#, "\n",
            r#"{"__CURSOR":"s=a;i=4","SYSLOG_IDENTIFIER":"cron","MESSAGE":"Failed password"}"#, "\n",
            r#"{"__CURSOR":"s=a;i=5","SYSLOG_IDEN"#
        );
        let (events, cursor) = parse_journal(text);
        assert_eq!(cursor.as_deref(), Some("s=a;i=4"), "the cut-off line is read again next time");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], json!({ "source": "sshd", "time": 1_793_874_030.5, "message": "Failed password for root from 203.0.113.9 port 2 ssh2", "fields": {} }));
        assert_eq!(events[1]["message"], "pam: authentication failure");
        assert!(events[1].get("time").is_none());
        let (_, bad) = parse_journal(r#"{"__CURSOR":"x y\n","MESSAGE":"m"}"#);
        assert!(bad.is_none(), "a cursor with spaces is never put into an argument");
    }

    #[test]
    fn syslog_lines_in_both_formats() {
        let old = parse_syslog_line("Nov  5 10:01:02 web01 sshd[123]: Invalid user admin from 198.51.100.4 port 22").unwrap();
        assert_eq!((old["source"].as_str(), old.get("time")), (Some("sshd"), None));
        let new = parse_syslog_line("2026-11-05T10:01:02.123456+01:00 web01 sudo: pam_unix(sudo:auth): authentication failure; user=bob").unwrap();
        assert_eq!(new["time"], "2026-11-05T10:01:02.123456+01:00");
        assert_eq!(new["message"], "pam_unix(sudo:auth): authentication failure; user=bob");
        assert!(parse_syslog_line("Nov  5 10:01:02 web01 CRON[9]: Failed password").is_none());
        assert!(parse_syslog_line("garbage").is_none());
        let chunk = b"ial line\nNov  5 10:01:02 h sshd[1]: Accepted publickey for bob from 10.0.0.2 port 5 ssh2\nNov  5 10:01:03 h sshd[1]: Failed password for x";
        let (events, offset) = parse_file_chunk(chunk, 100, true);
        assert_eq!(events.len(), 1);
        assert_eq!(offset, 100 + chunk.iter().rposition(|b| *b == b'\n').unwrap() as u64 + 1, "the incomplete last line waits");
    }

    #[test]
    fn macos_lines_after_the_last_timestamp() {
        let text = concat!(
            r#"{"timestamp":"2026-11-05 10:01:02.100000+0100","processImagePath":"/usr/sbin/sshd","eventMessage":"Failed password for root from 203.0.113.9 port 2 ssh2"}"#, "\n",
            r#"{"timestamp":"2026-11-05 10:01:03.000000+0100","processImagePath":"/usr/bin/sudo","eventMessage":"  bob : 3 incorrect password attempts ; TTY=ttys000"}"#, "\n",
            r#"{"count":2,"finished":1}"#
        );
        let (events, newest) = parse_macos(text, "");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["time"], "2026-11-05T10:01:02.100000+01:00");
        assert_eq!(newest.as_deref(), Some("2026-11-05 10:01:03.000000+0100"));
        let (again, _) = parse_macos(text, "2026-11-05 10:01:02.100000+0100");
        assert_eq!(again.len(), 1, "already sent lines are skipped");
    }

    #[test]
    fn the_cursor_is_kept_on_disk() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-authlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = Cursor { journal: Some("s=1".into()), ..Cursor::default() };
        c.store(&dir).unwrap();
        assert_eq!(Cursor::load(&dir), c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
