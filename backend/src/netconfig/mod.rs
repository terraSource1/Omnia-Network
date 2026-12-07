// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Read-only backup of network device configurations (session 4e, part B), in the style of
//! Oxidized/RANCID: Omnia reads the running configuration of switches, routers and firewalls over
//! SSH once a day (and on "Back up now"), keeps every version that changed, shows what changed and
//! raises an alert on every change. It is evidence for NIS2.
//!
//! Omnia only READS. The remote commands are the fixed read-only constants of `collect::Profile`,
//! compiled into the binary; nothing taken from data is ever sent to a device. The SSH rules are
//! those of `host_inventory::ssh` (shared code): the system `ssh` client, `StrictHostKeyChecking=yes`
//! against Omnia's own known_hosts (`data/netconfig/known_hosts`, one line per device under the
//! alias `omnia-netcfg-<id>`, written only after an Admin accepted the scanned fingerprint),
//! Omnia's Ed25519 key in `data/keys`, the address, port and user validated and passed as separate
//! arguments, output and time limits. A device password is sealed (`secret_box`) and reaches ssh
//! only through its askpass helper (`collect::answer_askpass_if_requested`), never on a command
//! line, in a file, in a log or in an answer.
//!
//! Parts: `store` (tables, devices, versions, known_hosts), `collect` (profiles, ssh, host key
//! scan), `redact` (secrets and volatile lines), `diff` (unified diff), `job` (daily run, "Back up
//! now", alerts), `routes` (the Admin API). Device output is untrusted text: capped, decoded
//! lossily, stored as text and never put into HTML by the server.

pub mod collect;
pub mod diff;
pub mod job;
pub mod redact;
pub mod routes;
pub mod store;

/// Environment switch: `OMNIA_NETCONFIG=off` keeps the daily job from starting and refuses scans
/// and "Back up now" (tests, smoke server).
pub const ENABLE_ENV: &str = "OMNIA_NETCONFIG";
/// Accepted device host keys (`omnia-netcfg-<id> <type> <base64>`), separate from the server inventory's.
pub const KNOWN_HOSTS_DIR: &str = "data/netconfig";
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";

pub fn env_enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

pub fn known_hosts_path(project_root: &std::path::Path) -> std::path::PathBuf {
    project_root.join(KNOWN_HOSTS_DIR).join(KNOWN_HOSTS_FILE)
}

/// The name a device's host key is stored and looked up under.
pub fn host_alias(id: i64) -> String {
    format!("omnia-netcfg-{id}")
}

/// The routes under `/api/netconfig/` (all Admin, `access_control`).
pub fn routes() -> axum::Router<crate::context::AppContext> {
    routes::routes()
}
