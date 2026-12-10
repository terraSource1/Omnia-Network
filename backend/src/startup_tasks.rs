// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The rest of Python's `lifespan` (src/main.py) that is not a route: log rotation, the
//! canary decoy ports and the UFW log monitor; plus the re-apply of the quarantine firewall
//! rules. The calendar scheduler and the network monitor have their own switches
//! (calendar_runner.rs, network_monitor.rs).
//!
//! `OMNIA_STARTUP_TASKS=off` skips them (for tests); any other value, the old "python" and
//! "both" included (see legacy_switches.rs), or none, runs them in this process.
//!
//! Release 0.3.0: log rotation, the quarantine re-apply and the login-ban sweep always run, they open
//! no socket. `OMNIA_STARTUP_TASKS=off` (tests) only keeps the network-facing part away: the decoy
//! ports (also closed unless the setting `decoy_ports_enabled` is on) and the firewall-log follower.

use crate::context::AppContext;
use crate::port_scan_detector::{self, PortScanDetector};
use flate2::{Compression, GzBuilder};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

pub const ENV: &str = "OMNIA_STARTUP_TASKS";
/// `rotate_logs` defaults: 5 MB, three compressed copies.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const BACKUP_COUNT: u32 = 3;

pub fn enabled() -> bool {
    enabled_for(std::env::var(ENV).ok().as_deref())
}

fn enabled_for(value: Option<&str>) -> bool {
    crate::util_parse::switch_value(ENV, value, true)
}

fn rotate_one(log_dir: &Path, name: &str, log: &Path) -> std::io::Result<()> {
    for i in (1..BACKUP_COUNT).rev() {
        let older = log_dir.join(format!("{name}.{i}.gz"));
        if older.exists() {
            std::fs::rename(&older, log_dir.join(format!("{name}.{}.gz", i + 1)))?;
        }
    }
    let content = std::fs::read(log)?;
    let mtime = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as u32);
    // the header gzip.open writes: original name without ".gz", current time
    let target = std::fs::File::create(log_dir.join(format!("{name}.1.gz")))?;
    let mut encoder = GzBuilder::new().filename(format!("{name}.1")).mtime(mtime).write(target, Compression::new(9));
    encoder.write_all(&content)?;
    encoder.finish()?;
    // copytruncate: whoever has the file open keeps writing to it
    std::fs::OpenOptions::new().write(true).open(log)?.set_len(0)
}

/// `src/core/log_rotator.rotate_logs`: every `*.log` over 5 MB is copied to `.1.gz`
/// (older copies shift up to `.3.gz`) and truncated in place. Returns the rotated names.
pub fn rotate_logs(log_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(log_dir) else { return Vec::new() };
    let mut rotated = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if !name.ends_with(".log") {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if meta.len() <= MAX_LOG_BYTES {
            continue;
        }
        match rotate_one(log_dir, &name, &path) {
            Ok(()) => rotated.push(name),
            Err(e) => tracing::warn!("Could not rotate {}: {e}", path.display()),
        }
    }
    rotated
}

/// Starts what Python's `lifespan` started besides the scheduler and the network monitor.
pub async fn start(ctx: &AppContext) {
    let log_dir = ctx.settings.project_root.join("logs");
    let rotated = tokio::task::spawn_blocking(move || rotate_logs(&log_dir)).await.unwrap_or_default();
    if !rotated.is_empty() {
        tracing::info!("Rotated logs: {}", rotated.join(", "));
    }
    // blocks and quarantines still valid go through the one block path again (by mode), then
    // expired blocks, proposals, chain rules and quarantines are swept every minute
    tokio::spawn(crate::host_firewall::start(ctx.pool.clone()));
    // login bans: expired ones lifted, the firewall rules of the others put back, then a sweep every minute
    tokio::spawn(crate::login_defense::run(ctx.clone()));
    if !enabled() {
        tracing::info!("Decoy ports and firewall-log monitor left out ({ENV}={})", std::env::var(ENV).unwrap_or_default());
        return;
    }
    let detector = Arc::new(PortScanDetector::default());
    // the traps' switch (self_defense_traps.rs) can close and reopen the decoy listeners
    ctx.traps.start_decoys(ctx, detector.clone(), port_scan_detector::canary_ports(ctx)).await;
    // runs only when the host has a readable firewall log; polls every 2 s (was 200 ms)
    port_scan_detector::start_ufw_log_monitor(ctx.clone(), detector, port_scan_detector::ufw_log_path());
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[test]
    fn switch_matches_the_calendar_one() {
        assert!(enabled_for(None));
        assert!(enabled_for(Some("rust")));
        assert!(enabled_for(Some("python")));
        assert!(enabled_for(Some("both")));
        assert!(!enabled_for(Some(" OFF ")));
    }

    #[test]
    fn rotates_like_python() {
        let dir = std::env::temp_dir().join(format!("omnia-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = vec![b'x'; MAX_LOG_BYTES as usize + 1];
        std::fs::write(dir.join("app.log"), &big).unwrap();
        std::fs::write(dir.join("small.log"), b"keep").unwrap();
        std::fs::write(dir.join("other.txt"), &big).unwrap();
        std::fs::write(dir.join("app.log.1.gz"), b"one").unwrap();
        std::fs::write(dir.join("app.log.2.gz"), b"two").unwrap();
        std::fs::write(dir.join("app.log.3.gz"), b"three").unwrap();

        assert_eq!(rotate_logs(&dir), ["app.log"]);
        assert_eq!(std::fs::metadata(dir.join("app.log")).unwrap().len(), 0);
        assert_eq!(std::fs::read(dir.join("small.log")).unwrap(), b"keep");
        assert_eq!(std::fs::metadata(dir.join("other.txt")).unwrap().len(), big.len() as u64);
        assert_eq!(std::fs::read(dir.join("app.log.2.gz")).unwrap(), b"one");
        assert_eq!(std::fs::read(dir.join("app.log.3.gz")).unwrap(), b"two");
        let mut out = Vec::new();
        let mut decoder = GzDecoder::new(std::fs::File::open(dir.join("app.log.1.gz")).unwrap());
        decoder.read_to_end(&mut out).unwrap();
        assert_eq!(out, big);
        assert_eq!(decoder.header().unwrap().filename(), Some(&b"app.log.1"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
