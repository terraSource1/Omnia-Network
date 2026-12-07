// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B (hand-off piece): run log capture and tail. The agent's stdout and stderr reach the
//! server through one pipe; [`LogWriter`] appends to `run.log` and, once it would pass 2 MB,
//! renames it to `run.log.1` (replacing the older one) and starts again: at most ~4 MB per run.
//! [`tail`] returns the last lines, each cut to 2000 characters. Log lines are attacker
//! input: the UI escapes them, the server never interprets them. Contract: spec §Sandbox, §API B.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const LOG_FILE: &str = "run.log";
pub const ROTATED_FILE: &str = "run.log.1";
pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_TAIL_LINES: usize = 1000;
pub const DEFAULT_TAIL_LINES: usize = 200;
pub const MAX_LINE_CHARS: usize = 2000;

/// Appends to `<run_dir>/run.log` with the size cap and one rotation.
pub struct LogWriter {
    dir: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
}

fn open_log(dir: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(dir.join(LOG_FILE))
}

impl LogWriter {
    pub fn create(dir: &Path) -> std::io::Result<Self> {
        Self::with_limit(dir, MAX_LOG_BYTES)
    }

    pub fn with_limit(dir: &Path, max_bytes: u64) -> std::io::Result<Self> {
        let file = open_log(dir)?;
        let size = file.metadata()?.len();
        Ok(Self { dir: dir.to_path_buf(), file, size, max_bytes })
    }

    /// Appends `chunk`; rotates first when it would pass the cap. A chunk larger than the cap
    /// keeps only its end.
    pub fn write(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        let chunk = if chunk.len() as u64 > self.max_bytes { &chunk[chunk.len() - self.max_bytes as usize..] } else { chunk };
        if self.size + chunk.len() as u64 > self.max_bytes {
            self.file.flush()?;
            std::fs::rename(self.dir.join(LOG_FILE), self.dir.join(ROTATED_FILE))?;
            self.file = open_log(&self.dir)?;
            self.size = 0;
        }
        self.file.write_all(chunk)?;
        self.size += chunk.len() as u64;
        Ok(())
    }

    /// One line written by the supervisor itself (start, exit), marked so it is not mistaken
    /// for agent output.
    pub fn note(&mut self, text: &str) -> std::io::Result<()> {
        self.write(format!("[omnia] {text}\n").as_bytes())
    }
}

/// The text of a log file's last `max_bytes` (files are capped, so this is at most 2 MB).
fn read_end(path: &Path, max_bytes: u64) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn cut(line: &str) -> String {
    match line.char_indices().nth(MAX_LINE_CHARS) {
        Some((index, _)) => line[..index].to_string(),
        None => line.to_string(),
    }
}

/// The last `lines` lines (at most 1000) of the run's log, the rotated file first when needed.
pub fn tail(run_dir: &Path, lines: usize) -> Vec<String> {
    let wanted = lines.clamp(1, MAX_TAIL_LINES);
    let current = read_end(&run_dir.join(LOG_FILE), MAX_LOG_BYTES);
    let mut all: Vec<&str> = current.lines().collect();
    let rotated;
    if all.len() < wanted {
        rotated = read_end(&run_dir.join(ROTATED_FILE), MAX_LOG_BYTES);
        let mut older: Vec<&str> = rotated.lines().collect();
        older.extend(all);
        all = older;
    }
    let skip = all.len().saturating_sub(wanted);
    all[skip..].iter().map(|line| cut(line)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-shield-logs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_log_rotates_once_at_the_cap_and_the_tail_spans_both_files() {
        let dir = dir("rotate");
        let mut log = LogWriter::with_limit(&dir, 100).unwrap();
        for i in 0..30 {
            log.write(format!("line {i:02}\n").as_bytes()).unwrap();
        }
        assert!(std::fs::metadata(dir.join(LOG_FILE)).unwrap().len() <= 100);
        assert!(std::fs::metadata(dir.join(ROTATED_FILE)).unwrap().len() <= 100);
        let last = tail(&dir, 3);
        assert_eq!(last, vec!["line 27", "line 28", "line 29"]);
        let more = tail(&dir, 20);
        assert_eq!(more.last().unwrap(), "line 29");
        assert!(more.len() > 12, "the rotated file fills the tail: {}", more.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_lines_are_cut_and_invalid_utf8_is_replaced() {
        let dir = dir("cut");
        let mut log = LogWriter::create(&dir).unwrap();
        log.write("é".repeat(3000).as_bytes()).unwrap();
        log.write(b"\n\xff\xfe end\n").unwrap();
        let lines = tail(&dir, 10);
        assert_eq!(lines[0].chars().count(), MAX_LINE_CHARS);
        assert!(lines[1].ends_with(" end"));
        assert_eq!(tail(&dir, 5000).len(), 2, "the count is capped, not an error");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
