// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Log collection and analysis (session 8, part A): a syslog receiver, the log and file-integrity
//! batches of the endpoint agents, fixed detection rules, a searchable `log_events` table and an
//! optional Wazuh connector. Logs never leave the company: nothing here sends a line anywhere.
//!
//! - `parse`: RFC 3164 / RFC 5424 syslog lines.
//! - `rules`: the fixed detection rules (data, not code paths) and the brute-force counter.
//! - `store`: `log_events` (row cap + retention), the settings row.
//! - `syslog`: UDP receiver on 10514 (`OMNIA_SYSLOG_ADDR`), Admin source allow-list.
//! - `ingest`: `POST /api/endpoint/logs` and `/api/endpoint/fim` (agent token, size and rate caps).
//! - `fim`: per-agent watched paths, baseline and change detection.
//! - `wazuh`: reads alerts from a Wazuh indexer over HTTPS (Admin URL, sealed password).
//! - `routes`: the UI routes under `/api/logs/*`.
//!
//! Every text that arrives from a log line, a PC or Wazuh is attacker data: control characters are
//! removed, the length is capped on input (`clean`), the UI escapes it, and no action is decided on
//! it. Rules give a fixed rule id; the brute-force threat is decided on a parsed IP address and a
//! count. Everything is off by default: `OMNIA_LOGS=off` closes the whole module, `OMNIA_SYSLOG=off`
//! keeps the receiver closed, `OMNIA_WAZUH=off` stops the connector; the receiver and the connector
//! also need an Admin to switch them on.

pub mod fim;
pub mod ingest;
pub mod parse;
pub mod routes;
pub mod rules;
pub mod store;
pub mod syslog;
pub mod wazuh;

use crate::context::AppContext;
use std::time::Duration;

pub const LOGS_ENV: &str = "OMNIA_LOGS";
pub const SYSLOG_ENV: &str = "OMNIA_SYSLOG";
pub const WAZUH_ENV: &str = "OMNIA_WAZUH";

/// The longest message kept per event (characters), and in Lite.
const MAX_MESSAGE_CHARS: usize = 1024;
const MAX_MESSAGE_CHARS_LITE: usize = 512;
/// Host, application, user names.
pub const MAX_FIELD_CHARS: usize = 128;
const RETENTION_EVERY: Duration = Duration::from_secs(3600);

fn env_on(name: &str) -> bool {
    crate::util_parse::switch_is_on(std::env::var(name).ok().as_deref())
}

/// The whole module (ingest routes, receiver, connector, retention job).
pub fn logs_env_on() -> bool {
    env_on(LOGS_ENV)
}

pub fn syslog_env_on() -> bool {
    logs_env_on() && env_on(SYSLOG_ENV)
}

pub fn wazuh_env_on() -> bool {
    logs_env_on() && env_on(WAZUH_ENV)
}

pub fn max_message_chars(lite: bool) -> usize {
    if lite { MAX_MESSAGE_CHARS_LITE } else { MAX_MESSAGE_CHARS }
}

/// Attacker text made safe to store: control characters (including ANSI escapes' ESC) dropped,
/// whitespace runs kept as single spaces, at most `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    let mut count = 0;
    let mut last_space = false;
    for c in text.chars() {
        if count >= max {
            break;
        }
        let c = if c.is_whitespace() { ' ' } else { c };
        if c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}') {
            continue;
        }
        if c == ' ' && last_space {
            continue;
        }
        last_space = c == ' ';
        out.push(c);
        count += 1;
    }
    out.trim().to_string()
}

/// Starts the receiver, the connector and the retention job (each idle until enabled).
pub fn spawn(ctx: AppContext) {
    if !logs_env_on() {
        tracing::info!("log collection off ({LOGS_ENV}=off)");
        return;
    }
    syslog::spawn(ctx.clone());
    wazuh::spawn(ctx.clone());
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RETENTION_EVERY).await;
            let settings = store::LogSettings::load(&ctx.pool).await;
            if let Err(e) = store::apply_retention(&ctx.pool, settings.retention_days, ctx.settings.lite).await {
                tracing::warn!("log retention not applied: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_drops_controls_and_caps_length() {
        assert_eq!(clean("a\x1b[31mb\r\n\tc  d\u{202e}e", 100), "a[31mb c de");
        assert_eq!(clean(&"x".repeat(5000), 10).len(), 10);
        assert_eq!(clean("  <script>  ", 100), "<script>");
        assert_eq!(clean("àèì😀", 3), "àèì");
    }
}
