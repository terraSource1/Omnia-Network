// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The host firewall mode (`system_settings` key `host_firewall_mode`, ADR 0001 section 3):
//! - `off`: Omnia only refuses a blocked address itself (HTTP 403);
//! - `propose`, the default (also when the key is absent or holds anything else): the refusal
//!   plus a proposal with the exact command for the host's own tool, which the admin runs;
//! - `own_chain`: the refusal plus a drop rule in Omnia's own chain `OMNIA-INPUT`.
//!
//! `host_firewall_block_hours` (default 24) is how long a block, a proposal and a rule last.

use sqlx::SqlitePool;
use std::sync::atomic::{AtomicU8, Ordering};

pub const MODE_KEY: &str = "host_firewall_mode";
pub const HOURS_KEY: &str = "host_firewall_block_hours";
pub const DEFAULT_HOURS: u32 = 24;
pub const MAX_HOURS: u32 = 8760;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Propose,
    OwnChain,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Propose => "propose",
            Self::OwnChain => "own_chain",
        }
    }

    /// An exact stored or sent value; None for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "propose" => Some(Self::Propose),
            "own_chain" => Some(Self::OwnChain),
            _ => None,
        }
    }

    /// The stored value, read as `propose` when absent or unknown (the safe value).
    pub fn from_stored(value: Option<&str>) -> Self {
        value.map(str::trim).and_then(Self::parse).unwrap_or(Self::Propose)
    }

    fn to_u8(self) -> u8 {
        self as u8
    }

    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Off,
            2 => Self::OwnChain,
            _ => Self::Propose,
        }
    }
}

/// The last mode read from the database, for callers without one (the firewall probe and
/// Omnia Shield's rule calls). Starts as `propose`: nothing is written before a read says so.
static LAST: AtomicU8 = AtomicU8::new(1);

pub fn last_read() -> Mode {
    Mode::from_u8(LAST.load(Ordering::Relaxed))
}

async fn setting(pool: &SqlitePool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(key).fetch_optional(pool).await.ok().flatten()
}

/// The mode stored now (a read error counts as absent: `propose`).
pub async fn load(pool: &SqlitePool) -> Mode {
    let mode = Mode::from_stored(setting(pool, MODE_KEY).await.as_deref());
    LAST.store(mode.to_u8(), Ordering::Relaxed);
    mode
}

/// Hours a block lasts: the stored value within 1..=8760, else 24.
pub async fn block_hours(pool: &SqlitePool) -> u32 {
    hours_from(setting(pool, HOURS_KEY).await.as_deref())
}

pub fn hours_from(value: Option<&str>) -> u32 {
    value.and_then(|v| v.trim().parse::<u32>().ok()).filter(|h| (1..=MAX_HOURS).contains(h)).unwrap_or(DEFAULT_HOURS)
}

pub async fn save(pool: &SqlitePool, mode: Mode, hours: u32) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    for (key, value) in [(MODE_KEY, mode.as_str().to_string()), (HOURS_KEY, hours.to_string())] {
        sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    LAST.store(mode.to_u8(), Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_or_unknown_mode_reads_as_propose() {
        assert_eq!(Mode::from_stored(None), Mode::Propose);
        assert_eq!(Mode::from_stored(Some("")), Mode::Propose);
        assert_eq!(Mode::from_stored(Some("OWN_CHAIN")), Mode::Propose);
        assert_eq!(Mode::from_stored(Some("iptables")), Mode::Propose);
        assert_eq!(Mode::from_stored(Some(" off ")), Mode::Off);
        assert_eq!(Mode::from_stored(Some("own_chain")), Mode::OwnChain);
        for mode in [Mode::Off, Mode::Propose, Mode::OwnChain] {
            assert_eq!(Mode::parse(mode.as_str()), Some(mode));
            assert_eq!(Mode::from_u8(mode.to_u8()), mode);
        }
    }

    #[test]
    fn block_hours_stay_in_range() {
        assert_eq!(hours_from(None), 24);
        assert_eq!(hours_from(Some("4")), 4);
        assert_eq!(hours_from(Some("0")), 24);
        assert_eq!(hours_from(Some("8761")), 24);
        assert_eq!(hours_from(Some("x")), 24);
    }
}
