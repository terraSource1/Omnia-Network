// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Windows-only parts. NOT compiled on the Linux development machine (no Windows toolchain
//! there): they are built and tested inside the Windows VM / test PC (backend/deploy/windows_vm/).

pub mod acl;
pub mod eventlog;
pub mod events;
pub mod registry;
pub mod service;
pub mod software;

use std::time::Duration;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

/// UTF-16, NUL-terminated, for the W functions.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Text from a UTF-16 buffer up to its first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn filetime_secs(ft: &FILETIME) -> f64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    ticks as f64 / 10_000_000.0
}

/// Working set (MB) and average CPU (% of one core since start) of this process.
pub fn usage(uptime: Duration) -> (Option<f64>, Option<f64>) {
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing; the counters
    // struct is plain data, zero-initialised, with its size passed as `cb`.
    unsafe {
        let process = GetCurrentProcess();
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ram = (GetProcessMemoryInfo(process, &mut counters, counters.cb) != 0).then(|| counters.WorkingSetSize as f64 / 1_048_576.0);
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        let cpu = (GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) != 0)
            .then(|| crate::runner::usage::average_cpu(filetime_secs(&kernel) + filetime_secs(&user), uptime))
            .flatten();
        (ram, cpu)
    }
}
