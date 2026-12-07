// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one place that decides whether a device or a server is online, with every threshold as a
//! named constant.
//!
//! Inventory devices (`Asset_Hardware.Stato_Connessione`):
//! - the network monitor decides on each cycle: a device is up when it answers ping, its service
//!   port, or (phones and tablets only) the kernel neighbour cache ([`asset_answers`]); it is
//!   written `Disconnesso` after [`FAILED_PINGS_BEFORE_OFFLINE`] failed cycles in a row (one when
//!   the check is forced), and `Connesso` again as soon as it answers;
//! - device telemetry without an explicit state is offline at [`TELEMETRY_OFFLINE_RSSI_DBM`] or below;
//! - readers ask [`asset_state_is_online`]: `Connesso` or `Online` in any case, trimmed. This is
//!   the rule the frontend should use too. [`asset_state_is_connected`] is the exact state the
//!   monitor writes, used where the old exact comparison is kept (see the PR of session 6).
//!
//! Remote servers (the server agent pushes telemetry): online while the last push is younger
//! than [`REMOTE_SERVER_OFFLINE_AFTER_SECS`] ([`is_online`] with [`Kind::RemoteServer`]).

/// The state the network monitor writes for a device that answers.
pub const ASSET_ONLINE: &str = "Connesso";
/// The state the network monitor writes for a device that stopped answering.
pub const ASSET_OFFLINE: &str = "Disconnesso";
/// Another spelling of online found in the inventory (manual edits, probes, self-healing).
pub const ASSET_ONLINE_ALIAS: &str = "Online";
/// Failed ping cycles in a row before a device is marked offline.
pub const FAILED_PINGS_BEFORE_OFFLINE: i64 = 2;
/// The same, when the cycle is forced (`POST /api/fleet/pinger/run`, scan and disconnection views).
pub const FAILED_PINGS_BEFORE_OFFLINE_FORCED: i64 = 1;
/// Telemetry without a state: at or below this signal the device counts as disconnected.
pub const TELEMETRY_OFFLINE_RSSI_DBM: f64 = -85.0;
/// A remote server that has not pushed telemetry for this long is offline.
pub const REMOTE_SERVER_OFFLINE_AFTER_SECS: f64 = 45.0;

/// Objects whose presence is decided by the age of their last sign of life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A remote server running the Omnia server agent.
    RemoteServer,
}

impl Kind {
    pub const fn offline_after_secs(self) -> f64 {
        match self {
            Kind::RemoteServer => REMOTE_SERVER_OFFLINE_AFTER_SECS,
        }
    }
}

/// Online while the last sign of life (`last_seen`, seconds since the epoch) is younger than the
/// kind's threshold; at exactly the threshold it is offline.
pub fn is_online(last_seen: f64, now: f64, kind: Kind) -> bool {
    now - last_seen < kind.offline_after_secs()
}

/// What one ping cycle says about a device: it answers ping, its service port, or, for phones
/// and tablets that sleep their radio, the kernel neighbour cache.
pub fn asset_answers(ping_online: bool, service_active: bool, mobile: bool, neighbour_active: bool) -> bool {
    ping_online || service_active || (mobile && neighbour_active)
}

/// Whether a device that did not answer this cycle is now offline: `fails` counts this cycle too.
pub fn asset_goes_offline(fails: i64, forced: bool, previous_state: &str) -> bool {
    let threshold = if forced { FAILED_PINGS_BEFORE_OFFLINE_FORCED } else { FAILED_PINGS_BEFORE_OFFLINE };
    fails >= threshold || previous_state == ASSET_OFFLINE
}

/// The state telemetry implies when it carries none.
pub fn telemetry_state(rssi_dbm: f64) -> &'static str {
    if rssi_dbm <= TELEMETRY_OFFLINE_RSSI_DBM { ASSET_OFFLINE } else { ASSET_ONLINE }
}

/// Whether a stored `Stato_Connessione` means online: `Connesso` or `Online`, any case, trimmed.
pub fn asset_state_is_online(state: Option<&str>) -> bool {
    state.map(str::trim).is_some_and(|s| s.eq_ignore_ascii_case(ASSET_ONLINE) || s.eq_ignore_ascii_case(ASSET_ONLINE_ALIAS))
}

/// Whether a stored `Stato_Connessione` is exactly the monitor's online state.
pub fn asset_state_is_connected(state: Option<&str>) -> bool {
    state == Some(ASSET_ONLINE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_server_is_offline_from_the_threshold_on() {
        let now = 1_000_000.0;
        assert!(is_online(now, now, Kind::RemoteServer));
        assert!(is_online(now - 44.999, now, Kind::RemoteServer));
        assert!(!is_online(now - 45.0, now, Kind::RemoteServer));
        assert!(!is_online(now - 45.001, now, Kind::RemoteServer));
        assert!(!is_online(0.0, now, Kind::RemoteServer));
    }

    #[test]
    fn a_device_answers_by_ping_service_or_neighbour_cache_if_mobile() {
        assert!(asset_answers(true, false, false, false));
        assert!(asset_answers(false, true, false, false));
        assert!(asset_answers(false, false, true, true));
        assert!(!asset_answers(false, false, false, true));
        assert!(!asset_answers(false, false, true, false));
    }

    #[test]
    fn a_device_goes_offline_after_two_failures_or_one_when_forced() {
        assert!(!asset_goes_offline(1, false, ASSET_ONLINE));
        assert!(asset_goes_offline(2, false, ASSET_ONLINE));
        assert!(asset_goes_offline(1, true, ASSET_ONLINE));
        assert!(asset_goes_offline(1, false, ASSET_OFFLINE));
        assert!(!asset_goes_offline(0, true, "Wartung"));
    }

    #[test]
    fn telemetry_signal_boundary() {
        assert_eq!(telemetry_state(-85.0), ASSET_OFFLINE);
        assert_eq!(telemetry_state(-90.0), ASSET_OFFLINE);
        assert_eq!(telemetry_state(-84.9), ASSET_ONLINE);
        assert_eq!(telemetry_state(-65.0), ASSET_ONLINE);
    }

    #[test]
    fn stored_states() {
        for online in ["Connesso", "Online", "online", " connesso ", "CONNESSO"] {
            assert!(asset_state_is_online(Some(online)), "{online}");
        }
        for offline in ["Disconnesso", "disconnesso", "wartung", "Offline", "", "non online"] {
            assert!(!asset_state_is_online(Some(offline)), "{offline}");
        }
        assert!(!asset_state_is_online(None));
        assert!(asset_state_is_connected(Some("Connesso")));
        assert!(!asset_state_is_connected(Some("Online")) && !asset_state_is_connected(Some("connesso")) && !asset_state_is_connected(None));
    }
}
