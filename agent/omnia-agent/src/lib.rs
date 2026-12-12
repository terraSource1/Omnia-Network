// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia endpoint agent for Windows, macOS and Linux. Platform-independent core (tested on Linux)
//! plus the Windows parts behind `#[cfg(windows)]` (service, Event Log, installed software from
//! the registry) and the Unix parts behind `#[cfg(unix)]` (SIGTERM stop, auth log, packages).
//!
//! What the agent does: scans Admin-chosen folders with the signed rule bundle (YARA + SHA-256),
//! watches chosen files (FIM), reads login events (Windows event ids, journald/auth.log, the macOS
//! unified log), lists installed software, sends inventory, status, posture, listening ports and
//! connections (`collect`), and sends the results to Omnia. It never uploads a file, never deletes
//! or quarantines anything, never changes a setting. Results wait in an on-disk queue while the network is down.

pub mod bundle;
pub mod client;
pub mod collect;
pub mod config;
pub mod eventxml;
pub mod exec;
pub mod fim;
pub mod log;
pub mod protocol;
pub mod queue;
// release signatures of agent binaries, the offline Omnia release key (threat T-014)
pub mod release;
// active response: blocks of one attacking address on this PC, on the Admin's decision (contract 034)
pub mod response;
// central configuration, token renewal, uninstall at next contact (session 20b-conn B)
pub mod remote;
pub mod runner;
pub mod scan;
pub mod tls;
// agent updates from Omnia (session 20b-conn C)
pub mod update;

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod win;

/// Declared limits (docs/S8_ENDPOINT.md): the agent stays within these.
pub mod limits {
    /// Resident memory target while idle / while scanning (measured in the VM tests).
    pub const RAM_IDLE_MB: u64 = 15;
    pub const RAM_SCAN_MB: u64 = 60;
    /// Average CPU of one core while scanning (the scanner sleeps between files).
    pub const CPU_SCAN_PERCENT: u64 = 25;
}

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// `omnia-agent licenses`: the licence (AGPL-3.0-only), NOTICE and the third-party notices of the
/// crates built into this binary, compiled in from the repository root so the single program
/// Omnia serves for download carries them.
pub const LEGAL_NOTICES: &str = concat!(
    include_str!("../../../NOTICE"),
    "\n\n",
    include_str!("../../../LICENSE"),
    "\n\n",
    include_str!("../../../THIRD_PARTY_NOTICES.md"),
);

#[cfg(test)]
mod legal_tests {
    #[test]
    fn the_binary_carries_the_licence_notice_and_third_party_notices() {
        let text = super::LEGAL_NOTICES;
        assert!(text.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
        assert!(text.contains("Copyright (C) 2026 Salvatore Lombardo (TerraSource)"));
        assert!(text.contains("# Third-party notices"));
        assert!(text.contains("<!-- BEGIN RUST CRATES"));
    }
}
