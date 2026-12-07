// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Linux and macOS parts: clean stop on SIGTERM/SIGINT (systemd `omnia-agent.service`, launchd
//! `org.omnia-network.agent`), the host name, the private-folder check, the process's own usage,
//! and what `install`/`uninstall` mean here (the packages do it). The agent runs in the
//! foreground (`omnia-agent run`) under the service manager.

pub mod authlog;
pub mod software;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// The flag the signal handler sets (initialised once, before the handler is installed).
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

extern "C" fn on_signal(_: libc::c_int) {
    // only an atomic load (OnceLock, already set) and an atomic store: async-signal-safe
    if let Some(flag) = STOP.get() {
        flag.store(true, Ordering::Relaxed);
    }
}

/// SIGTERM (service stop) and SIGINT (Ctrl+C) set the returned flag; the runner finishes its
/// round, the folder scan stops before its next file, and the process exits normally.
pub fn stop_on_signals() -> Arc<AtomicBool> {
    let flag = STOP.get_or_init(|| Arc::new(AtomicBool::new(false))).clone();
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: `action` is zero-initialised plain data with the handler and flags set; the
        // handler only touches atomics; a null `oldact` is allowed.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
    flag
}

/// The host name from the OS (`gethostname`), `unknown` when it cannot be read.
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is 256 bytes and that length is passed; the result is cut at the first NUL.
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let name: String = String::from_utf8_lossy(&buf[..end]).chars().filter(|c| !c.is_control()).take(128).collect();
    if ok && !name.trim().is_empty() { name.trim().to_string() } else { "unknown".to_string() }
}

/// The config and data folders must not be writable by group or others and must belong to root
/// or to the user running the agent; the agent refuses to start otherwise (someone else could
/// swap the configuration, the server key or the queue).
pub fn check_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir).map_err(|e| format!("{} not readable: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != me {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!("{} is writable by group or others (chmod 700)", dir.display()));
    }
    Ok(())
}

fn sysconf(name: libc::c_int) -> Option<f64> {
    // SAFETY: sysconf has no preconditions; -1 means unknown.
    let value = unsafe { libc::sysconf(name) };
    (value > 0).then_some(value as f64)
}

/// Resident memory (MB) and average CPU (% of one core since start), from /proc (page size and
/// clock ticks asked from the OS: 16 KiB pages on a Raspberry Pi 5).
#[cfg(target_os = "linux")]
pub fn usage(uptime: Duration) -> (Option<f64>, Option<f64>) {
    let page = sysconf(libc::_SC_PAGESIZE).unwrap_or(4096.0);
    let ticks_per_sec = sysconf(libc::_SC_CLK_TCK).unwrap_or(100.0);
    let ram = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|p| p.parse::<f64>().ok()))
        .map(|pages| pages * page / 1_048_576.0);
    let cpu = std::fs::read_to_string("/proc/self/stat").ok().and_then(|s| {
        let rest = s.rsplit_once(')')?.1;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let ticks: f64 = fields.get(11)?.parse::<f64>().ok()? + fields.get(12)?.parse::<f64>().ok()?;
        crate::runner::usage::average_cpu(ticks / ticks_per_sec, uptime)
    });
    (ram, cpu)
}

/// Peak resident memory (MB; macOS reports `ru_maxrss` in bytes) and average CPU from getrusage.
#[cfg(not(target_os = "linux"))]
pub fn usage(uptime: Duration) -> (Option<f64>, Option<f64>) {
    let _ = sysconf;
    // SAFETY: `ru` is plain data written by getrusage for this process.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return (None, None);
    }
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1_000_000.0;
    let ram = cfg!(target_os = "macos").then(|| ru.ru_maxrss as f64 / 1_048_576.0);
    let cpu = crate::runner::usage::average_cpu(secs(ru.ru_utime) + secs(ru.ru_stime), uptime);
    (ram, cpu)
}

/// `install` / `uninstall` on Linux and macOS: the packages do it; this only explains how.
pub fn service_help(install: bool) -> Result<String, String> {
    let text = if cfg!(target_os = "macos") {
        if install {
            "On macOS the .pkg installs /usr/local/bin/omnia-agent and the launchd daemon org.omnia-network.agent\n\
             (/Library/LaunchDaemons/org.omnia-network.agent.plist, runs `omnia-agent run` as root).\n\
             After `sudo OMNIA_ENROL_CODE=... omnia-agent enrol --server URL --public-key HEX` start it with\n\
             `sudo launchctl bootstrap system /Library/LaunchDaemons/org.omnia-network.agent.plist`."
        } else {
            "On macOS: `sudo launchctl bootout system/org.omnia-network.agent`, then remove\n\
             /Library/LaunchDaemons/org.omnia-network.agent.plist, /usr/local/bin/omnia-agent and\n\
             /Library/Application Support/Omnia Agent (configuration, token, queue)."
        }
    } else if install {
        "On Linux the .deb/.rpm installs /usr/bin/omnia-agent and the systemd unit omnia-agent.service\n\
         (runs `omnia-agent run` as root). It never enrols by itself: run\n\
         `sudo OMNIA_ENROL_CODE=... omnia-agent enrol --server URL --public-key HEX`, then\n\
         `sudo systemctl enable --now omnia-agent.service`."
    } else {
        "On Linux remove the package (`apt remove omnia-agent` or `dnf remove omnia-agent`): it stops and\n\
         disables omnia-agent.service. Configuration and token stay in /etc/omnia-agent, data in\n\
         /var/lib/omnia-agent until the package is purged or the folders are deleted.\n\
         Installed with Omnia's one-line command: as root `sh /usr/local/lib/omnia-agent/uninstall.sh`\n\
         (when the install script left it). By hand: `sudo systemctl disable --now omnia-agent`, or with OpenRC\n\
         (Alpine) as root `rc-service omnia-agent stop && rc-update del omnia-agent default`; then delete\n\
         /usr/local/bin/omnia-agent, /usr/local/lib/omnia-agent, the service file\n\
         (/etc/systemd/system/omnia-agent.service or /etc/init.d/omnia-agent), /etc/omnia-agent and\n\
         /var/lib/omnia-agent."
    };
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn host_name_and_usage_come_from_the_os() {
        let name = hostname();
        assert!(!name.is_empty() && name.len() <= 128);
        let (ram, _) = usage(Duration::from_secs(1));
        assert!(ram.is_some_and(|r| r > 0.0 && r < 1024.0));
    }

    #[test]
    fn a_folder_others_can_write_is_refused() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::config::create_private_dir(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(check_private_dir(&dir).is_ok());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_private_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_uninstall_help_covers_systemd_and_openrc() {
        let text = service_help(false).unwrap();
        if cfg!(target_os = "linux") {
            assert!(text.contains("systemctl disable --now omnia-agent") && text.contains("rc-update del omnia-agent default"), "{text}");
            assert!(text.contains("/etc/init.d/omnia-agent") && text.contains("/usr/local/lib/omnia-agent"), "{text}");
            assert!(text.contains("sh /usr/local/lib/omnia-agent/uninstall.sh"), "the helper install.sh.tmpl leaves");
        }
    }

    #[test]
    fn sigterm_sets_the_stop_flag() {
        let flag = stop_on_signals();
        assert!(!flag.load(Ordering::Relaxed));
        // SAFETY: raise delivers SIGTERM to this process, whose handler was installed above.
        unsafe { libc::raise(libc::SIGTERM) };
        assert!(flag.load(Ordering::Relaxed));
        assert!(Arc::ptr_eq(&flag, &stop_on_signals()), "one flag for the whole process");
        flag.store(false, Ordering::Relaxed);
    }
}
