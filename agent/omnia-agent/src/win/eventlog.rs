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
    EvtClose, EvtCreateRenderContext, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextSystem, EvtRenderEventValues, EvtRenderEventXml, EvtSystemEventRecordId, EVT_HANDLE, EVT_VARIANT,
};

const CURSOR_FILE: &str = "eventlog.cursor.json";
const CHANNELS: [&str; 2] = ["Security", "System"];
/// Events read per log and round at most.
const MAX_PER_ROUND: usize = 500;
/// The first run reads only the last hour.
const FIRST_RUN_WINDOW_MS: u64 = 3_600_000;
const BATCH: usize = 32;
const RENDER_MAX_BYTES: u32 = 64 * 1024;
/// A larger event is rendered once more with the size Windows asks for, up to this.
const RENDER_LIMIT_BYTES: u32 = 1024 * 1024;
/// Room for the system properties of one event (EVT_VARIANT array plus its strings).
const SYSTEM_VALUES_BYTES: usize = 16 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cursor {
    last_record: BTreeMap<String, u64>,
    /// Events of the last round passed over because their XML could not be read (the runner logs
    /// them: never skipped in silence).
    #[serde(skip)]
    pub unreadable: usize,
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
    let mut size = RENDER_MAX_BYTES;
    loop {
        let mut buf: Vec<u16> = vec![0; (size / 2) as usize];
        let mut used: u32 = 0;
        let mut props: u32 = 0;
        // SAFETY: `buf` is `size` bytes long and that size is passed; EvtRender writes at most that
        // many bytes and reports the size used (or needed).
        let ok = unsafe { EvtRender(0, event, EvtRenderEventXml, size, buf.as_mut_ptr().cast(), &mut used, &mut props) };
        if ok != 0 {
            return Some(super::from_wide(&buf));
        }
        // too small: once more with the size Windows asked for, within the limit
        if used <= size || used > RENDER_LIMIT_BYTES {
            return None;
        }
        size = used.next_multiple_of(2);
    }
}

/// The render context for the system properties (record id without the event's XML).
fn system_context() -> Handle {
    // SAFETY: no value paths are passed (count 0, null pointer), as EvtRenderContextSystem requires.
    Handle(unsafe { EvtCreateRenderContext(0, std::ptr::null(), EvtRenderContextSystem) })
}

/// The EventRecordID of an event from its system properties, so the cursor moves over an event
/// whose XML cannot be rendered or parsed.
fn record_id(context: &Handle, event: EVT_HANDLE) -> Option<u64> {
    if context.0 == 0 {
        return None;
    }
    // u64 elements keep the EVT_VARIANT array aligned
    let mut buf: Vec<u64> = vec![0; SYSTEM_VALUES_BYTES / 8];
    let mut used: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: `buf` is SYSTEM_VALUES_BYTES long and that size is passed; on success it starts with
    // `count` EVT_VARIANT values, one per system property in EVT_SYSTEM_PROPERTY_ID order.
    let ok = unsafe { EvtRender(context.0, event, EvtRenderEventValues, SYSTEM_VALUES_BYTES as u32, buf.as_mut_ptr().cast(), &mut used, &mut count) };
    let index = EvtSystemEventRecordId as usize;
    if ok == 0 || (count as usize) <= index || used as usize > SYSTEM_VALUES_BYTES {
        return None;
    }
    // SAFETY: the buffer holds `count` > index initialised EVT_VARIANT values (checked above).
    let value: EVT_VARIANT = unsafe { std::ptr::read(buf.as_ptr().cast::<EVT_VARIANT>().add(index)) };
    // EvtVarTypeUInt64 = 10; any other type (EvtVarTypeNull when absent) is no record id
    if value.Type != 10 {
        return None;
    }
    // SAFETY: the type says the union holds a UInt64.
    Some(unsafe { value.Anonymous.UInt64Val })
}

/// The newest EventRecordID of a log (one event read backwards), None when it cannot be read.
fn newest_record(channel: &str) -> Option<u64> {
    let path = super::wide(channel);
    let xpath = super::wide("*");
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the call.
    let results = Handle(unsafe { EvtQuery(0, path.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) });
    if results.0 == 0 {
        return None;
    }
    let mut event: EVT_HANDLE = 0;
    let mut returned: u32 = 0;
    // SAFETY: room for one handle; it is wrapped and closed.
    let ok = unsafe { EvtNext(results.0, 1, &mut event, 0, 0, &mut returned) };
    if ok == 0 || returned == 0 {
        return None;
    }
    let event = Handle(event);
    record_id(&system_context(), event.0)
}

/// What one read of a channel gave: the highest record read (the cursor) and the events to forward.
#[derive(Default)]
struct ChannelRead {
    last: Option<u64>,
    events: Vec<LogEvent>,
    unreadable: usize,
}

fn read_channel(channel: &str, ids: &[u32], after: Option<u64>) -> Result<ChannelRead, String> {
    let path = super::wide(channel);
    let xpath = super::wide(&query(ids, after));
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the call.
    let results = Handle(unsafe { EvtQuery(0, path.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | EvtQueryForwardDirection) });
    if results.0 == 0 {
        return Err(format!("EvtQuery {channel} failed"));
    }
    let context = system_context();
    let mut read = ChannelRead::default();
    let mut taken = 0_usize;
    while taken < MAX_PER_ROUND {
        let mut events: [EVT_HANDLE; BATCH] = [0; BATCH];
        let mut returned: u32 = 0;
        let batch = BATCH.min(MAX_PER_ROUND.saturating_sub(taken));
        // SAFETY: `batch` fits in `events`; each returned handle is wrapped and closed.
        let ok = unsafe { EvtNext(results.0, batch as u32, events.as_mut_ptr(), 0, 0, &mut returned) };
        if ok == 0 || returned == 0 {
            break;
        }
        // every event counts against the round's limit and moves the cursor by its record id (read
        // from the system properties), also when its XML does not render or parse
        taken += returned as usize;
        for event in events.iter().take(returned as usize) {
            let handle = Handle(*event);
            let parsed = render(handle.0).and_then(|xml| eventxml::parse_event(&xml, channel));
            let record = record_id(&context, handle.0).or(parsed.as_ref().map(|(record, _)| *record));
            read.last = read.last.max(record);
            match parsed {
                Some((_, event)) if eventxml::is_forwarded(&event) => read.events.push(event),
                Some(_) => {}
                None => read.unreadable += 1,
            }
        }
    }
    Ok(read)
}

/// New events since the cursor, cursor advanced.
pub fn read_new(cursor: &mut Cursor, ids: &[u32]) -> Result<Vec<LogEvent>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut all = Vec::new();
    let mut failed = None;
    cursor.unreadable = 0;
    for channel in CHANNELS {
        let stored = cursor.last_record.get(channel).copied();
        // a cleared log starts again at record 1: read it from the start (its first event is the
        // 1102 "log cleared" this agent must not miss)
        let after = eventxml::cursor_after(stored, stored.and_then(|_| newest_record(channel)));
        match read_channel(channel, ids, after) {
            Ok(read) => {
                match read.last {
                    Some(record) => {
                        cursor.last_record.insert(channel.to_string(), record);
                    }
                    // cleared and nothing matching since: start from 0 next time as well
                    None if after != stored => {
                        cursor.last_record.insert(channel.to_string(), 0);
                    }
                    None => {}
                }
                all.extend(read.events);
                cursor.unreadable += read.unreadable;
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
