// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Start, stop and error entries of the service in the Windows Application log (Event Viewer >
//! Windows Logs > Application, source "OmniaAgent"). The installer registers the source with the
//! .NET message file, so Event Viewer shows each entry's text as written; without the source the
//! entry is still written, with a "description cannot be found" note. Only fixed texts and the
//! agent's own error messages (a path at most): never a token or server data. Uncompiled on Linux.

use super::wide;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE,
};

/// The source name, the same as the service.
pub const SOURCE: &str = super::service::SERVICE_NAME;
/// Longest text written in one entry.
const MAX_CHARS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// 1000: the service started and the agent runs.
    Started,
    /// 1001: the service stopped (Stop or shutdown).
    Stopped,
    /// 1002: the agent did not start (not enrolled, damaged configuration, wrong folder permissions).
    NotStarted,
}

impl Entry {
    pub fn id(self) -> u32 {
        match self {
            Entry::Started => 1000,
            Entry::Stopped => 1001,
            Entry::NotStarted => 1002,
        }
    }

    fn kind(self) -> u16 {
        match self {
            Entry::Started | Entry::Stopped => EVENTLOG_INFORMATION_TYPE,
            Entry::NotStarted => EVENTLOG_ERROR_TYPE,
        }
    }
}

/// One line of text, at most `MAX_CHARS`, without control characters.
pub fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(MAX_CHARS).collect()
}

/// Writes one entry; a failure is ignored (the local `agent.log` has the same line).
pub fn write(entry: Entry, text: &str) {
    let source = wide(SOURCE);
    let message = wide(&clean(text));
    let strings = [message.as_ptr()];
    // SAFETY: both buffers are NUL-terminated UTF-16 that outlive the calls; the handle is
    // checked for null and closed once; no user SID and no raw data are passed.
    unsafe {
        let log = RegisterEventSourceW(std::ptr::null(), source.as_ptr());
        if log.is_null() {
            return;
        }
        ReportEventW(log, entry.kind(), 0, entry.id(), std::ptr::null_mut(), 1, 0, strings.as_ptr(), std::ptr::null());
        DeregisterEventSource(log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_have_fixed_ids_and_one_clean_line() {
        assert_eq!([Entry::Started.id(), Entry::Stopped.id(), Entry::NotStarted.id()], [1000, 1001, 1002]);
        assert_eq!(clean("a\r\nb\tc"), "a  b c");
        assert_eq!(clean(&"x".repeat(5000)).chars().count(), MAX_CHARS);
    }
}
