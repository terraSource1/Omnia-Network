// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Per-run tokens. The supervisor (part B) issues one when a run starts and passes it to the
//! sandboxed process in `OMNIA_SHIELD_TOKEN`; the proxy and the guard (part C) map it back to the
//! agent and run. A stopped or killed run's token is revoked at once. Tokens live only in memory:
//! after a server restart nothing is running, so nothing needs them.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunToken {
    pub agent_id: i64,
    pub run_id: i64,
}

static TOKENS: LazyLock<Mutex<HashMap<String, RunToken>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn table() -> std::sync::MutexGuard<'static, HashMap<String, RunToken>> {
    TOKENS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A new random 256-bit token (64 hex characters) for this run.
pub fn issue(agent_id: i64, run_id: i64) -> String {
    let token = hex::encode(rand::random::<[u8; 32]>());
    table().insert(token.clone(), RunToken { agent_id, run_id });
    token
}

pub fn lookup(token: &str) -> Option<RunToken> {
    if token.len() != 64 {
        return None;
    }
    table().get(token).copied()
}

pub fn revoke_run(run_id: i64) {
    table().retain(|_, t| t.run_id != run_id);
}

pub fn revoke_agent(agent_id: i64) {
    table().retain(|_, t| t.agent_id != agent_id);
}

pub fn revoke_all() {
    table().clear();
}

/// How many runs hold a token (the proxy stops when this is 0).
pub fn active_count() -> usize {
    table().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_tokens_map_back_until_revoked() {
        let a = issue(9001, 1);
        let b = issue(9002, 2);
        assert_eq!(lookup(&a), Some(RunToken { agent_id: 9001, run_id: 1 }));
        assert_eq!(lookup("short"), None);
        revoke_agent(9001);
        assert_eq!(lookup(&a), None);
        assert!(lookup(&b).is_some());
        revoke_run(2);
        assert_eq!(lookup(&b), None);
    }
}
