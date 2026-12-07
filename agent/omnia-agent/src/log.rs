// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A small local log file (`agent.log` in the data folder) read by `collect_diagnostics.ps1`.
//! Only fixed texts, error codes and the start of a failed posture script's error output are
//! written: never a token, a path content or server data.
//! Capped: when it passes `MAX_BYTES` it becomes `agent.log.1` (the older one is replaced).

use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FILE: &str = "agent.log";
const MAX_BYTES: u64 = 256 * 1024;

pub fn line(dir: &Path, text: &str) {
    let path = dir.join(FILE);
    if std::fs::metadata(&path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, dir.join(format!("{FILE}.1")));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{now} {}", text.replace(['\r', '\n'], " "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_rotates_at_its_cap() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let long = "x".repeat(1024);
        for _ in 0..300 {
            line(&dir, &long);
        }
        assert!(std::fs::metadata(dir.join(FILE)).unwrap().len() <= MAX_BYTES + 2048);
        assert!(dir.join(format!("{FILE}.1")).exists());
        line(&dir, "a\nb");
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(text.lines().last().unwrap().ends_with(" a b"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
