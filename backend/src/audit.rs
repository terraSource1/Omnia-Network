// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security audit trail, appended to the same file and in the same format as
//! `log_security_event` in `src/core/security.py` (`logs/security_audit.log`).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Appends and rewrites (`rewrite_lines`) of the file go one at a time in the process.
static FILE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(project_root: &Path) -> Self {
        Self { path: project_root.join("logs").join("security_audit.log") }
    }

    pub fn record(&self, event_type: &str, details: &str, client_ip: &str) {
        let line = format!(
            "[{}] [{}] IP={} | {}\n",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            event_type.to_uppercase(),
            client_ip,
            details
        );
        let _lock = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let result = self
            .path
            .parent()
            .map(std::fs::create_dir_all)
            .transpose()
            .and_then(|_| std::fs::OpenOptions::new().create(true).append(true).open(&self.path))
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if let Err(e) = result {
            tracing::error!("Audit log write failure: {e}");
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rewrites the file line by line (session 20a: retention and the erasure of a person's data):
    /// `edit` returns the new line, or `None` to drop it. A missing file is no error. The new file
    /// replaces the old one only when complete (a temporary file, then a rename), and appends wait
    /// meanwhile. Returns (lines changed, lines dropped).
    pub fn rewrite_lines(&self, edit: &mut dyn FnMut(&str) -> Option<String>) -> std::io::Result<(u64, u64)> {
        let _lock = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(e),
        };
        let temp = self.path.with_extension("log.rewrite");
        let copied = (|| {
            let (mut changed, mut dropped) = (0_u64, 0_u64);
            let mut out = std::io::BufWriter::new(std::fs::File::create(&temp)?);
            for line in std::io::BufReader::new(file).lines() {
                let line = line?;
                match edit(&line) {
                    Some(new) => {
                        changed += u64::from(new != line);
                        out.write_all(new.as_bytes())?;
                        out.write_all(b"\n")?;
                    }
                    None => dropped += 1,
                }
            }
            out.flush()?;
            out.get_ref().sync_all()?;
            Ok::<_, std::io::Error>((changed, dropped))
        })();
        // an unreadable line or a full disk leaves the old file as it was
        let (changed, dropped) = copied.inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })?;
        if changed == 0 && dropped == 0 {
            std::fs::remove_file(&temp)?;
            return Ok((0, 0));
        }
        std::fs::rename(&temp, &self.path)?;
        Ok((changed, dropped))
    }
}

/// The local time a text log line starts with (`[YYYY-mm-dd HH:MM:SS] ...`), if it has one.
pub fn line_time(line: &str) -> Option<chrono::NaiveDateTime> {
    let stamp = line.strip_prefix('[')?.get(..19)?;
    chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S").ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_python_format() {
        let dir = std::env::temp_dir().join(format!("omnia-audit-{}", std::process::id()));
        let log = AuditLog::new(&dir);
        log.record("login_failed", "Invalid credentials for user 'x'", "192.168.50.9");
        let text = std::fs::read_to_string(dir.join("logs/security_audit.log")).unwrap();
        assert!(text.ends_with("] [LOGIN_FAILED] IP=192.168.50.9 | Invalid credentials for user 'x'\n"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rewriting_changes_and_drops_lines_and_a_missing_file_is_fine() {
        let dir = std::env::temp_dir().join(format!("omnia-audit-rewrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = AuditLog::new(&dir);
        assert_eq!(log.rewrite_lines(&mut |l| Some(l.to_string())).unwrap(), (0, 0));
        log.record("a", "one 'bob'", "1");
        log.record("b", "two", "1");
        log.record("c", "three", "1");
        let counts = log.rewrite_lines(&mut |l| if l.contains("two") { None } else { Some(l.replace("'bob'", "'p'")) }).unwrap();
        assert_eq!(counts, (1, 1));
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(text.contains("one 'p'") && !text.contains("two") && text.contains("three"), "{text}");
        assert!(!log.path().with_extension("log.rewrite").exists());
        assert!(line_time(text.lines().next().unwrap()).is_some() && line_time("no time").is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
