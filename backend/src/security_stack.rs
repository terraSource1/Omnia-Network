// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The security tools already on this host (ADR 0001 section 4), read-only: CrowdSec, fail2ban,
//! Wazuh, OSSEC, Suricata, auditd, AIDE, ClamAV, ufw, firewalld, nftables and iptables.
//! Evidence comes only from files anyone may read: programs in `PATH` (and the usual sbin
//! folders), systemd unit files and their `*.wants` links, process names in `/proc/*/comm` and,
//! for ufw, `ENABLED=yes` in `/etc/ufw/ufw.conf`. No program is run, nothing privileged and
//! nothing on the network. A tool is `active` when its process runs, its unit is enabled or its
//! configuration says so. The answer is cached for 10 minutes.
//!
//! `GET /api/security/stack` (admin) answers `{tools:[{id,name,kind,active,evidence}]}` with the
//! tools found; the first-run wizard and the firewall `propose` mode use it.

use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(600);
/// Processes looked at, at most (a busy host has a few hundred).
const MAX_PROCESSES: usize = 20_000;
/// Folders searched besides `PATH`: a service's `PATH` often lacks the sbin folders.
const STANDARD_DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
const UNIT_DIRS: [&str; 4] = ["etc/systemd/system", "run/systemd/system", "lib/systemd/system", "usr/lib/systemd/system"];

/// One tool found on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub active: bool,
    pub evidence: Vec<String>,
}

struct Spec {
    id: &'static str,
    name: &'static str,
    kind: &'static str,
    programs: &'static [&'static str],
    units: &'static [&'static str],
    processes: &'static [&'static str],
    /// Files whose presence is evidence (relative to the root).
    files: &'static [&'static str],
}

const SPECS: [Spec; 12] = [
    Spec { id: "crowdsec", name: "CrowdSec", kind: "ips", programs: &["cscli", "crowdsec"], units: &["crowdsec.service"], processes: &["crowdsec"], files: &[] },
    Spec {
        id: "fail2ban",
        name: "fail2ban",
        kind: "ips",
        programs: &["fail2ban-client", "fail2ban-server"],
        units: &["fail2ban.service"],
        processes: &["fail2ban-server"],
        files: &[],
    },
    Spec {
        id: "wazuh",
        name: "Wazuh",
        kind: "hids",
        programs: &[],
        units: &["wazuh-agent.service", "wazuh-manager.service"],
        processes: &["wazuh-agentd", "wazuh-modulesd", "wazuh-analysisd", "wazuh-execd"],
        files: &["var/ossec/bin/wazuh-control"],
    },
    Spec {
        id: "ossec",
        name: "OSSEC",
        kind: "hids",
        programs: &[],
        units: &["ossec.service", "ossec-hids.service"],
        processes: &["ossec-agentd", "ossec-analysisd", "ossec-execd"],
        files: &["var/ossec/bin/ossec-control"],
    },
    Spec { id: "suricata", name: "Suricata", kind: "nids", programs: &["suricata"], units: &["suricata.service"], processes: &["suricata", "Suricata-Main"], files: &[] },
    Spec { id: "auditd", name: "auditd", kind: "audit", programs: &["auditd", "auditctl"], units: &["auditd.service"], processes: &["auditd"], files: &[] },
    Spec {
        id: "aide",
        name: "AIDE",
        kind: "integrity",
        programs: &["aide"],
        units: &["aidecheck.timer", "aidecheck.service", "dailyaidecheck.timer", "dailyaidecheck.service"],
        processes: &["aide"],
        files: &[],
    },
    Spec {
        id: "clamav",
        name: "ClamAV",
        kind: "antivirus",
        programs: &["clamscan", "clamd", "freshclam"],
        units: &["clamav-daemon.service", "clamav-freshclam.service", "clamd@.service"],
        processes: &["clamd", "freshclam"],
        files: &[],
    },
    Spec { id: "ufw", name: "ufw", kind: "firewall", programs: &["ufw"], units: &["ufw.service"], processes: &[], files: &[] },
    Spec { id: "firewalld", name: "firewalld", kind: "firewall", programs: &["firewall-cmd", "firewalld"], units: &["firewalld.service"], processes: &["firewalld"], files: &[] },
    Spec { id: "nftables", name: "nftables", kind: "firewall", programs: &["nft"], units: &["nftables.service"], processes: &[], files: &[] },
    Spec {
        id: "iptables",
        name: "iptables",
        kind: "firewall",
        programs: &["iptables", "ip6tables"],
        units: &["iptables.service", "netfilter-persistent.service"],
        processes: &[],
        files: &[],
    },
];

/// Where detection looks: `root` is `/` on a real host and a fixture folder in tests.
pub struct Host {
    pub root: PathBuf,
    /// Program folders, absolute (read below `root`).
    pub program_dirs: Vec<PathBuf>,
}

impl Host {
    /// This machine: `PATH` plus the standard folders.
    pub fn this_machine() -> Self {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
        dirs.extend(STANDARD_DIRS.iter().map(PathBuf::from));
        let mut seen = std::collections::HashSet::new();
        dirs.retain(|d| d.is_absolute() && seen.insert(d.clone()));
        Self { root: PathBuf::from("/"), program_dirs: dirs }
    }

    fn under(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    fn program(&self, name: &str) -> Option<String> {
        self.program_dirs.iter().map(|d| d.join(name)).find(|p| self.under(p).is_file()).map(|p| p.display().to_string())
    }

    fn unit_file(&self, unit: &str) -> Option<String> {
        UNIT_DIRS.iter().map(|d| Path::new("/").join(d).join(unit)).find(|p| self.under(p).exists()).map(|p| p.display().to_string())
    }

    /// `<target>.wants/<unit>` links under /etc/systemd/system: the unit is enabled.
    fn enabled_unit(&self, unit: &str) -> Option<String> {
        let dir = self.under(Path::new("/etc/systemd/system"));
        let entries = std::fs::read_dir(dir).ok()?;
        entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".wants")).find_map(|wants| {
            let link = Path::new("/etc/systemd/system").join(&wants).join(unit);
            self.under(&link).symlink_metadata().is_ok().then(|| format!("{wants}/{unit}"))
        })
    }

    /// The names in `/proc/<pid>/comm` (each name once).
    fn process_names(&self) -> std::collections::BTreeSet<String> {
        let Ok(entries) = std::fs::read_dir(self.under(Path::new("/proc"))) else {
            return Default::default();
        };
        entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
            .take(MAX_PROCESSES)
            .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
            .map(|name| name.trim().to_string())
            .collect()
    }

    fn ufw_enabled(&self) -> bool {
        std::fs::read_to_string(self.under(Path::new("/etc/ufw/ufw.conf")))
            .map(|text| text.lines().any(|l| matches!(l.trim().replace(['"', '\''], "").as_str(), "ENABLED=yes")))
            .unwrap_or(false)
    }
}

/// Every tool with at least one piece of evidence, in the fixed order above.
pub fn detect(host: &Host) -> Vec<Tool> {
    let running = host.process_names();
    SPECS
        .iter()
        .filter_map(|spec| {
            let mut evidence = Vec::new();
            let mut active = false;
            evidence.extend(spec.programs.iter().filter_map(|p| host.program(p)).map(|p| format!("program {p}")));
            evidence.extend(spec.files.iter().map(|f| Path::new("/").join(f)).filter(|f| host.under(f).is_file()).map(|f| format!("file {}", f.display())));
            for unit in spec.units {
                if let Some(path) = host.unit_file(unit) {
                    evidence.push(format!("unit {path}"));
                }
                if let Some(link) = host.enabled_unit(unit) {
                    evidence.push(format!("enabled {link}"));
                    active = true;
                }
            }
            for name in spec.processes.iter().filter(|p| running.contains(**p)) {
                evidence.push(format!("process {name}"));
                active = true;
            }
            if spec.id == "ufw" && host.ufw_enabled() {
                evidence.push("config /etc/ufw/ufw.conf ENABLED=yes".into());
                active = true;
            }
            (!evidence.is_empty()).then_some(Tool { id: spec.id, name: spec.name, kind: spec.kind, active, evidence })
        })
        .collect()
}

static CACHE: Mutex<Option<(Instant, Vec<Tool>)>> = Mutex::new(None);

/// [`detect`] on this machine, cached for 10 minutes.
pub async fn detected() -> Vec<Tool> {
    if let Some((at, tools)) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if at.elapsed() < CACHE_TTL {
            return tools.clone();
        }
    }
    let tools = tokio::task::spawn_blocking(|| detect(&Host::this_machine())).await.unwrap_or_default();
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), tools.clone()));
    tools
}

/// `GET /api/security/stack` (admin).
pub async fn stack() -> Response {
    Json(json!({ "tools": detected().await })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("omnia-stack-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn file(&self, path: &str, text: &str) -> &Self {
            let full = self.0.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
            self
        }

        fn host(&self) -> Host {
            Host { root: self.0.clone(), program_dirs: vec!["/usr/bin".into(), "/usr/sbin".into()] }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn an_empty_host_has_no_tools() {
        let fx = Fixture::new("empty");
        assert!(detect(&fx.host()).is_empty());
    }

    #[test]
    fn tools_are_found_from_programs_units_links_processes_and_config() {
        let fx = Fixture::new("full");
        fx.file("/usr/bin/cscli", "")
            .file("/lib/systemd/system/crowdsec.service", "")
            .file("/proc/412/comm", "crowdsec\n")
            .file("/proc/self-not-a-pid/comm", "fail2ban-server\n")
            .file("/usr/bin/fail2ban-client", "")
            .file("/usr/sbin/ufw", "")
            .file("/etc/ufw/ufw.conf", "# comment\nENABLED=yes\n")
            .file("/var/ossec/bin/wazuh-control", "")
            .file("/proc/77/comm", "wazuh-agentd\n")
            .file("/usr/lib/systemd/system/aidecheck.timer", "")
            .file("/etc/systemd/system/timers.target.wants/aidecheck.timer", "")
            .file("/usr/sbin/iptables", "");
        let tools = detect(&fx.host());
        let ids: Vec<&str> = tools.iter().map(|t| t.id).collect();
        assert_eq!(ids, ["crowdsec", "fail2ban", "wazuh", "aide", "ufw", "iptables"]);
        let get = |id: &str| tools.iter().find(|t| t.id == id).unwrap();
        assert!(get("crowdsec").active);
        assert_eq!(get("crowdsec").evidence, ["program /usr/bin/cscli", "unit /lib/systemd/system/crowdsec.service", "process crowdsec"]);
        assert!(!get("fail2ban").active, "a program alone is installed, not active; a non-pid folder is ignored");
        assert!(get("wazuh").active && get("wazuh").evidence.contains(&"file /var/ossec/bin/wazuh-control".to_string()));
        assert!(get("aide").active && get("aide").evidence.contains(&"enabled timers.target.wants/aidecheck.timer".to_string()));
        assert!(get("ufw").active);
        assert!(!get("iptables").active);
        assert_eq!((get("ufw").kind, get("aide").kind), ("firewall", "integrity"));
    }

    #[test]
    fn ufw_installed_but_disabled_is_not_active() {
        let fx = Fixture::new("ufw-off");
        fx.file("/usr/sbin/ufw", "").file("/etc/ufw/ufw.conf", "ENABLED=no\n");
        let tools = detect(&fx.host());
        assert_eq!(tools.len(), 1);
        assert!(!tools[0].active);
    }

    #[test]
    fn the_answer_has_the_shape_the_wizard_reads() {
        let tool = Tool { id: "ufw", name: "ufw", kind: "firewall", active: true, evidence: vec!["program /usr/sbin/ufw".into()] };
        let value = json!({ "tools": [tool] });
        assert_eq!(value["tools"][0]["id"], "ufw");
        let mut keys: Vec<&String> = value["tools"][0].as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["active", "evidence", "id", "kind", "name"]);
    }
}
