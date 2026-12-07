// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Runs one fixed, read-only command: an absolute program path from a fixed list of system
//! folders (never `PATH`), a fixed argument list (never a shell, never text built from data),
//! no stdin, stderr discarded, stdout capped, killed when it overruns its timeout.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The usual timeout of a fixed command (hard rule: at most 30 s).
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Where system programs are looked up (in this order). Nothing else is searched.
#[cfg(unix)]
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
#[cfg(not(unix))]
const SYSTEM_DIRS: [&str; 0] = [];

/// The absolute path of a system program, if it is installed in one of the system folders.
pub fn find_program(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\']) {
        return None;
    }
    SYSTEM_DIRS.iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
}

#[derive(Debug)]
pub struct Output {
    pub stdout: Vec<u8>,
    /// The output reached `max_bytes` and the command was stopped there.
    pub truncated: bool,
    /// Exit status 0 (false when killed after `max_bytes`).
    pub success: bool,
}

/// Runs `program args...` and returns its stdout (at most `max_bytes`). Err on a start failure
/// or a timeout (the command is killed then).
pub fn run(program: &Path, args: &[&str], timeout: Duration, max_bytes: usize) -> Result<Output, String> {
    let shown = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{shown} not started: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut stdout = child.stdout.take().ok_or("no stdout")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout).take(max_bytes as u64 + 1).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let Ok(mut buf) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{shown} timed out"));
    };
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
        let _ = child.kill();
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Output { stdout: buf, truncated, success: status.success() && !truncated }),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{shown} timed out"));
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn output_is_capped_and_slow_commands_are_killed() {
        let echo = find_program("echo").expect("echo");
        let out = run(&echo, &["hello world"], TIMEOUT, 1024).unwrap();
        assert_eq!((out.stdout.as_slice(), out.success, out.truncated), (&b"hello world\n"[..], true, false));
        let capped = run(&echo, &["hello world"], TIMEOUT, 5).unwrap();
        assert_eq!((capped.stdout.as_slice(), capped.truncated, capped.success), (&b"hello"[..], true, false));
        let sleep = find_program("sleep").expect("sleep");
        let started = Instant::now();
        assert!(run(&sleep, &["5"], Duration::from_millis(200), 64).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(find_program("no-such-program-omnia").is_none());
        // a bare name, looked up in the system folders only
        assert!(find_program("../bin/echo").is_none());
        assert!(find_program("echo").is_some_and(|p| p.is_absolute()));
    }
}
