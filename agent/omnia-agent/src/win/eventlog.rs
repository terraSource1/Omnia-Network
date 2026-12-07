// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reads new events with the configured ids from the Security and System logs (EvtQuery with an
//! XPath filter on EventID and EventRecordID, rendered as XML, parsed by `eventxml`). The last
//! record id per log is kept on disk so a restart does not resend. Uncompiled on Linux.

use crate::eventxml;
use crate::protocol::LogEvent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE,
};

const CURSOR_FILE: &str = "eventlog.cursor.json";
const CHANNELS: [&str; 2] = ["Security", "System"];
/// Events read per log and round at most.
const MAX_PER_ROUND: usize = 500;
/// The first run reads only the last hour.
const FIRST_RUN_WINDOW_MS: u64 = 3_600_000;
const BATCH: usize = 32;
const RENDER_MAX_BYTES: u32 = 64 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cursor {
    last_record: BTreeMap<String, u64>,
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

/// The XPath query for one log: only fixed numbers go into it.
pub fn query(ids: &[u32], after_record: Option<u64>) -> String {
    let ids = ids.iter().take(32).map(|id| format!("EventID={id}")).collect::<Vec<_>>().join(" or ");
    match after_record {
        Some(record) => format!("*[System[({ids}) and EventRecordID > {record}]]"),
        None => format!("*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {FIRST_RUN_WINDOW_MS}]]]"),
    }
}

struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle came from EvtQuery/EvtNext and is closed exactly once here.
            unsafe { EvtClose(self.0) };
        }
    }
}

fn render(event: EVT_HANDLE) -> Option<String> {
    let mut buf: Vec<u16> = vec![0; (RENDER_MAX_BYTES / 2) as usize];
    let mut used: u32 = 0;
    let mut props: u32 = 0;
    // SAFETY: `buf` is RENDER_MAX_BYTES long and that size is passed; EvtRender writes at most
    // that many bytes and reports the size used.
    let ok = unsafe { EvtRender(0, event, EvtRenderEventXml, RENDER_MAX_BYTES, buf.as_mut_ptr().cast(), &mut used, &mut props) };
    (ok != 0).then(|| super::from_wide(&buf))
}

fn read_channel(channel: &str, ids: &[u32], after: Option<u64>) -> Result<Vec<(u64, LogEvent)>, String> {
    let path = super::wide(channel);
    let xpath = super::wide(&query(ids, after));
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the call.
    let results = Handle(unsafe { EvtQuery(0, path.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | EvtQueryForwardDirection) });
    if results.0 == 0 {
        return Err(format!("EvtQuery {channel} failed"));
    }
    let mut out = Vec::new();
    while out.len() < MAX_PER_ROUND {
        let mut events: [EVT_HANDLE; BATCH] = [0; BATCH];
        let mut returned: u32 = 0;
        // SAFETY: `events` has room for BATCH handles; each returned handle is wrapped and closed.
        let ok = unsafe { EvtNext(results.0, BATCH as u32, events.as_mut_ptr(), 0, 0, &mut returned) };
        if ok == 0 || returned == 0 {
            break;
        }
        for event in events.iter().take(returned as usize) {
            let handle = Handle(*event);
            if let Some(parsed) = render(handle.0).and_then(|xml| eventxml::parse_event(&xml, channel)) {
                out.push(parsed);
            }
        }
    }
    Ok(out)
}

/// New events since the cursor, cursor advanced.
pub fn read_new(cursor: &mut Cursor, ids: &[u32]) -> Result<Vec<LogEvent>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut all = Vec::new();
    let mut failed = None;
    for channel in CHANNELS {
        let after = cursor.last_record.get(channel).copied();
        match read_channel(channel, ids, after) {
            Ok(events) => {
                if let Some(max) = events.iter().map(|(r, _)| *r).max() {
                    cursor.last_record.insert(channel.to_string(), max);
                }
                all.extend(events.into_iter().map(|(_, e)| e));
            }
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) if all.is_empty() => Err(e),
        _ => Ok(all),
    }
}

/// Boot events of the System log, newest first (at most 8): Kernel-General 12 and Kernel-Boot 27
/// (`collect::status::last_boot_time` picks the real boot). Fixed query, read-only.
pub fn boot_events() -> Result<Vec<LogEvent>, String> {
    const XPATH: &str = "*[System[(Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12) or (Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27)]]";
    let path = super::wide("System");
    let xpath = super::wide(XPATH);
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the call.
    let results = Handle(unsafe { EvtQuery(0, path.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) });
    if results.0 == 0 {
        return Err("EvtQuery System boot events failed".into());
    }
    let mut events: [EVT_HANDLE; 8] = [0; 8];
    let mut returned: u32 = 0;
    // SAFETY: `events` has room for 8 handles; each returned handle is wrapped and closed.
    let ok = unsafe { EvtNext(results.0, events.len() as u32, events.as_mut_ptr(), 0, 0, &mut returned) };
    if ok == 0 {
        return Ok(Vec::new());
    }
    Ok(events
        .iter()
        .take(returned as usize)
        .filter_map(|event| {
            let handle = Handle(*event);
            render(handle.0).and_then(|xml| eventxml::parse_event(&xml, "System")).map(|(_, e)| e)
        })
        .collect())
}
