// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Runs one fixed, read-only OS command: absolute program path, fixed argument list (never a
//! shell, never built from collected data), no stdin, output capped, killed at its timeout.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Default timeout of a command (hard rule: <= 30 s).
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout of the daily update query (`softwareupdate -l`, Windows Update search): <= 120 s.
pub const SLOW_TIMEOUT: Duration = Duration::from_secs(120);
/// Bytes kept from stdout and from stderr; the rest is read and dropped.
pub const OUTPUT_MAX: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Output {
    /// Exit code (`None` when killed by a signal).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// The first existing file among fixed absolute candidates.
pub fn find(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// A program in the fixed system folders (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`) on Unix.
#[cfg(unix)]
pub fn unix_tool(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
}

/// A program in `%SystemRoot%\System32` on Windows.
#[cfg(windows)]
pub fn system32(relative: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(relative)
}

fn reader(mut pipe: impl Read + Send + 'static, tx: mpsc::Sender<(bool, String)>, is_out: bool) {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let _ = (&mut pipe).take(OUTPUT_MAX).read_to_end(&mut kept);
        // drain the rest so the child never blocks on a full pipe
        let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        let _ = tx.send((is_out, String::from_utf8_lossy(&kept).into_owned()));
    });
}

/// Why a command gave no output at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The program could not be started (the OS error text).
    NotStarted(String),
    /// It ran past its timeout and was killed.
    TimedOut(Duration),
}

/// Runs `program args...` and returns its output, or `None` if it could not start or ran past
/// `timeout` (then it is killed).
pub fn run(program: &Path, args: &[&str], timeout: Duration) -> Option<Output> {
    run_checked(program, args, timeout).ok()
}

/// `run`, telling why there is no output.
pub fn run_checked(program: &Path, args: &[&str], timeout: Duration) -> Result<Output, Failure> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    command.env("LC_ALL", "C").env("LANG", "C");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().map_err(|e| Failure::NotStarted(e.to_string()))?;
    let (tx, rx) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        reader(out, tx.clone(), true);
    }
    if let Some(err) = child.stderr.take() {
        reader(err, tx, false);
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failure::TimedOut(timeout));
            }
        }
    };
    let mut output = Output { code: status.code(), ..Output::default() };
    // a grandchild could keep a pipe open: never wait past the deadline (+1 s) for the readers
    for _ in 0..2 {
        let left = deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(1);
        match rx.recv_timeout(left) {
            Ok((true, text)) => output.stdout = text,
            Ok((false, text)) => output.stderr = text,
            Err(_) => break,
        }
    }
    Ok(output)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_command_gives_its_output_and_a_slow_one_is_killed() {
        let sh = unix_tool("sh").expect("sh");
        let out = run(&sh, &["-c", "echo hi; echo err >&2; exit 3"], TIMEOUT).unwrap();
        assert_eq!(out.stdout.trim(), "hi");
        assert_eq!(out.stderr.trim(), "err");
        assert_eq!(out.code, Some(3));
        let started = Instant::now();
        assert_eq!(run_checked(&sh, &["-c", "sleep 5"], Duration::from_millis(200)).err(), Some(Failure::TimedOut(Duration::from_millis(200))));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(run(Path::new("/nonexistent/tool"), &[], TIMEOUT).is_none());
        assert!(matches!(run_checked(Path::new("/nonexistent/tool"), &[], TIMEOUT), Err(Failure::NotStarted(_))));
        assert!(find(&["/nonexistent/a", sh.to_str().unwrap()]).is_some());
    }
}
