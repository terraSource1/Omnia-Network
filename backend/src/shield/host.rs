// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A protection in this host's own firewall (iptables through `host_firewall::shield_rule`; on
//! Windows and macOS the whole protection through `host_firewall::shield_native`): the only
//! firewall Omnia ever changes, and only after an Admin confirmed. Blocking calls: run them in
//! `spawn_blocking`.

use super::rules::Chain;
use crate::host_firewall::{shield_native, shield_rule, ShieldOp};

/// Inserts `rules` (in `host_rules` order) into `chain`, all or nothing: a rule already present
/// is left alone; when one insert fails, the rules added so far are taken out again.
/// Returns whether all rules are in place and a log line.
pub fn apply(rules: &[Vec<String>], chain: Chain) -> (bool, String) {
    if let Some(done) = shield_native(ShieldOp::Apply, chain.as_str(), rules) {
        return done;
    }
    let chain = chain.as_str();
    let mut added: Vec<&Vec<String>> = Vec::new();
    for rule in rules {
        if shield_rule("-C", chain, rule).is_ok() {
            continue;
        }
        if let Err(log) = shield_rule("-I", chain, rule) {
            for done in added {
                let _ = shield_rule("-D", chain, done);
            }
            return (false, log);
        }
        added.push(rule);
    }
    (true, format!("{} iptables rules in {chain}", rules.len()))
}

/// Takes `rules` out of `chain`; failures (rule already gone, no permission) are ignored.
pub fn remove(rules: &[Vec<String>], chain: Chain) {
    if shield_native(ShieldOp::Remove, chain.as_str(), rules).is_some() {
        return;
    }
    for rule in rules {
        let _ = shield_rule("-D", chain.as_str(), rule);
    }
}

/// After a reboot the rules are gone: when any is missing, all are taken out and inserted again
/// in order (a DROP put back above existing ACCEPTs would block the allowed sources).
pub fn ensure(rules: &[Vec<String>], chain: Chain) -> (bool, String) {
    if let Some(done) = shield_native(ShieldOp::Ensure, chain.as_str(), rules) {
        return done;
    }
    if rules.iter().all(|r| shield_rule("-C", chain.as_str(), r).is_ok()) {
        return (true, "in place".into());
    }
    remove(rules, chain);
    apply(rules, chain)
}
