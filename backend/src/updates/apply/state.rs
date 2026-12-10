// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The install state file `data/updates/state`: plain `key=value` lines so the shell guard
//! (`backend/deploy/omnia-update-guard.sh`) reads and rewrites it without JSON. It lives outside
//! the database because a rollback restores the database. Written atomically (temp file + rename).

use std::io::Write;
use std::path::{Path, PathBuf};

pub const STATE_FILE: &str = "state";
pub const INSTALLED: &str = "installed";
pub const HEALTHY: &str = "healthy";
pub const ROLLED_BACK: &str = "rolled_back";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallState {
    /// `installed` (waiting for the health mark), `healthy` or `rolled_back`.
    pub state: String,
    pub from: String,
    pub to: String,
    /// Starts counted by the guard since the install.
    pub attempts: u32,
    /// The pre-update database backup (relative to the project root when inside it).
    pub backup: String,
    /// `data/updates/previous/<from>`.
    pub previous: String,
    /// The live database the guard restores (relative to the project root when inside it).
    pub db: String,
    pub started_at: String,
    /// Set by Omnia once a rollback was written to the history and notified.
    pub recorded: bool,
}

pub fn path(root: &Path) -> PathBuf {
    root.join(super::super::UPDATES_DIR).join(STATE_FILE)
}

/// Values never span lines (they are versions, dates and paths written by Omnia).
fn single_line(value: &str) -> bool {
    !value.contains(['\n', '\r'])
}

impl InstallState {
    pub fn parse(text: &str) -> Self {
        let mut s = InstallState::default();
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            // first line wins, as in the guard (`sed ... | head -n 1`)
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let value = value.to_string();
            match key {
                "state" => s.state = value,
                "from" => s.from = value,
                "to" => s.to = value,
                "attempts" => s.attempts = value.parse().unwrap_or(0),
                "backup" => s.backup = value,
                "previous" => s.previous = value,
                "db" => s.db = value,
                "started_at" => s.started_at = value,
                "recorded" => s.recorded = value == "1",
                _ => {}
            }
        }
        s
    }

    pub fn to_text(&self) -> Option<String> {
        let values = [&self.state, &self.from, &self.to, &self.backup, &self.previous, &self.db, &self.started_at];
        if !values.iter().all(|v| single_line(v)) {
            return None;
        }
        let mut text = format!(
            "state={}\nfrom={}\nto={}\nattempts={}\nbackup={}\nprevious={}\ndb={}\nstarted_at={}\n",
            self.state, self.from, self.to, self.attempts, self.backup, self.previous, self.db, self.started_at
        );
        if self.recorded {
            text.push_str("recorded=1\n");
        }
        Some(text)
    }
}

pub fn read(root: &Path) -> Option<InstallState> {
    let text = std::fs::read_to_string(path(root)).ok()?;
    Some(InstallState::parse(&text))
}

/// Writes the state file atomically (a temporary file next to it, synced, then renamed).
pub fn write(root: &Path, state: &InstallState) -> std::io::Result<()> {
    let text = state.to_text().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "multi-line value"))?;
    let target = path(root);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
        // The shell guard trusts this state only when it is owned by root or the service user
        // and nobody else can write it (omnia-update-guard.sh), whatever the service's umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let tmp = target.with_file_name(format!("{STATE_FILE}.tmp"));
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, &target)
}

pub fn remove(root: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path(root)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// A path as the guard sees it: relative to the project root when inside it.
pub fn display_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_first_line_wins() {
        let s = InstallState {
            state: INSTALLED.into(),
            from: "1.1.0".into(),
            to: "1.2.0".into(),
            attempts: 2,
            backup: "data/backups/pre_update_1.1.0_to_1.2.0_20261110_090000.db".into(),
            previous: "data/updates/previous/1.1.0".into(),
            db: "data/omnia_database.db".into(),
            started_at: "2026-11-10T09:00:00Z".into(),
            recorded: false,
        };
        let text = s.to_text().unwrap();
        assert_eq!(InstallState::parse(&text), s);
        assert!(!text.contains("recorded"));
        let twice = format!("state=rolled_back\n{text}recorded=1\nnoise line\n");
        let parsed = InstallState::parse(&twice);
        assert_eq!(parsed.state, ROLLED_BACK);
        assert!(parsed.recorded);
        assert_eq!(InstallState::parse("attempts=x").attempts, 0);
        let bad = InstallState { db: "a\nstate=healthy".into(), ..s };
        assert!(bad.to_text().is_none());
    }

    #[test]
    fn write_is_atomic_and_remove_is_idempotent() {
        let root = std::env::temp_dir().join(format!("omnia-state-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let s = InstallState { state: HEALTHY.into(), from: "1.0.0".into(), to: "1.1.0".into(), ..Default::default() };
        write(&root, &s).unwrap();
        assert_eq!(read(&root).unwrap(), s);
        assert!(!path(&root).with_file_name("state.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path(&root)), mode(path(&root).parent().unwrap())), (0o600, 0o700), "only the owner reaches the guard's state");
        }
        remove(&root).unwrap();
        remove(&root).unwrap();
        assert!(read(&root).is_none());
        assert_eq!(display_path(&root, &root.join("data/backups/x.db")), "data/backups/x.db");
        assert_eq!(display_path(&root, Path::new("/elsewhere/x.db")), "/elsewhere/x.db");
        let _ = std::fs::remove_dir_all(&root);
    }
}
