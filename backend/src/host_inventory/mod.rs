// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server inventory without installing anything (session 19f).
//!
//! Contract: `omnia-agent-notes/session19f-spec.md`. For every server Omnia keeps the latest
//! snapshot of its installed packages, listening ports, established connections per process and
//! the security updates its own package manager says are waiting, and matches the packages
//! against the local vulnerability lists (`crate::vuln`). Two sources fill the same tables:
//! - `ssh`: Linux servers read over SSH with fixed read-only commands, nothing installed (part A);
//! - `agent`: servers that already run the Omnia agent send the same data (part B).
//!
//! Session 20a-net adds read-only checks of a server on the internet (`server_checks`: sshd
//! settings, fail2ban/CrowdSec, automatic updates, ports reachable from outside), shared in shape
//! with the Omnia agent.
//! Parts: A `ssh`, `routes` (SSH hosts); B the agent route in `endpoint_agents`; C `parse` and
//! the vulnerability check, the read API; D the pages, texts and documentation.
//!
//! Every value that comes from a server is untrusted text: trimmed, capped, stored, shown
//! escaped and never used to decide anything.

pub mod agent;
pub mod collect;
pub mod db;
pub mod extras;
pub mod onboarding;
pub mod parse;
pub mod perf;
pub mod perf_job;
pub mod port_watch;
pub mod read;
pub mod routes;
pub mod server_checks;
pub mod snapshot;
pub mod ssh;
pub mod ssh_hosts;

/// `source_kind` of a host read over SSH (`ssh_hosts.id` is the `source_id`).
pub const SSH: &str = "ssh";
/// `source_kind` of a host that runs the Omnia agent (`endpoint_agents.id` is the `source_id`).
pub const AGENT: &str = "agent";

/// Caps per host (halved under `OMNIA_PROFILE=lite`, see `Caps::for_profile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub packages: usize,
    pub ports: usize,
    pub connections: usize,
    pub security_updates: usize,
}

impl Caps {
    pub const FULL: Caps = Caps { packages: 3000, ports: 500, connections: 2000, security_updates: 1000 };

    pub fn for_profile(lite: bool) -> Caps {
        if lite {
            let f = Self::FULL;
            Caps { packages: f.packages / 2, ports: f.ports / 2, connections: f.connections / 2, security_updates: f.security_updates / 2 }
        } else {
            Self::FULL
        }
    }
}

/// The routes under `/api/host-inventory/`.
pub fn routes() -> axum::Router<crate::context::AppContext> {
    routes::routes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lite_halves_every_cap() {
        let lite = Caps::for_profile(true);
        assert_eq!(lite.packages * 2, Caps::FULL.packages);
        assert_eq!(lite.connections * 2, Caps::FULL.connections);
        assert_eq!(Caps::for_profile(false), Caps::FULL);
    }
}
