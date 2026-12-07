// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Per-IP login throttling, as `BruteForceProtector` in `src/core/security.py`:
//! 5 failures within 10 minutes lock the address for 15 minutes.
//!
//! A password check takes an attempt with [`BruteForceProtector::reserve`] before it starts (the
//! attempt counts as a failure at once) and gives it back with [`BruteForceProtector::release`]
//! when the password was right: requests sent in parallel cannot all pass the lock check before
//! the first failure is counted (security test 2026-11-16, B9).
//!
//! Security test 2026-11-17 (A2): a success never wipes the history of the address. It gives back
//! only its own attempt; [`BruteForceProtector::succeed`] also forgets the failures of the same
//! user name from that address (the user who mistyped and then got it right), never those of
//! other names. A login with one's own account therefore cannot reset the count of guesses at
//! someone else's. On top of the address limit, [`BruteForceProtector::reserve_for`] slows down
//! one (address, user name) pair: after `FREE_PAIR_FAILURES` failures every further try waits a
//! delay that doubles up to an hour. The account itself is never locked (decision I6): the delay
//! holds only for the address that guesses.

use crate::audit::AuditLog;
use std::collections::HashMap;
use std::sync::Mutex;
use crate::util_time::now_secs as now;

const MAX_ATTEMPTS: usize = 5;
const LOCKOUT_SECS: f64 = 900.0;
const WINDOW_SECS: f64 = 600.0;
/// Failures of one (address, user name) pair that cost no delay: as many as the address limit
/// allows in a window, so the delay grows over the following windows.
const FREE_PAIR_FAILURES: u32 = MAX_ATTEMPTS as u32;
/// The delay after the first failure past the free ones; it doubles with each further failure.
const PAIR_BASE_DELAY_SECS: f64 = 30.0;
const PAIR_MAX_DELAY_SECS: f64 = 3600.0;
/// A pair is forgotten this long after its latest failure.
const PAIR_FORGET_SECS: f64 = 86_400.0;
/// Addresses and pairs remembered at once; above, the stale ones (then the oldest pairs) go.
const MAX_TRACKED: usize = 4096;

/// One failure counted for an address (a reserved attempt until it is given back).
#[derive(Debug, Clone)]
struct Failure {
    id: u64,
    at: f64,
    /// The lower-case user name tried, when the caller named one.
    user: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct Pair {
    failures: u32,
    last: f64,
}

#[derive(Default)]
struct State {
    next_id: u64,
    attempts: HashMap<String, Vec<Failure>>,
    lockouts: HashMap<String, f64>,
    /// (address, lower-case user name) -> failures
    pairs: HashMap<(String, String), Pair>,
}

/// An attempt taken by [`BruteForceProtector::reserve`], already counted as a failure.
#[derive(Debug)]
pub struct Attempt {
    ip: String,
    id: u64,
    at: f64,
    user: Option<String>,
    /// The pair's latest failure before this attempt, to put back when it is given back.
    pair_before: Option<f64>,
    /// The failures of the window this attempt completed, when it locked the address.
    locked: Option<Vec<Failure>>,
}

impl Attempt {
    /// This attempt locked the address: a wrong password answers with the lockout.
    pub fn locked_now(&self) -> bool {
        self.locked.is_some()
    }

    /// Seconds of the lockout this attempt started.
    pub fn lockout_secs(&self) -> u64 {
        LOCKOUT_SECS as u64
    }
}

fn user_key(username: &str) -> String {
    username.trim().to_lowercase()
}

/// The wait after `failures` failures of one pair (0 while they are free).
fn pair_delay(failures: u32) -> f64 {
    if failures < FREE_PAIR_FAILURES {
        return 0.0;
    }
    let doublings = (failures - FREE_PAIR_FAILURES).min(16);
    (PAIR_BASE_DELAY_SECS * f64::from(1u32 << doublings)).min(PAIR_MAX_DELAY_SECS)
}

impl State {
    /// Drops what no longer counts when too many addresses or pairs are remembered.
    fn prune(&mut self, now: f64) {
        if self.attempts.len() > MAX_TRACKED {
            self.attempts.retain(|_, window| window.iter().any(|f| now - f.at < WINDOW_SECS));
        }
        if self.pairs.len() > MAX_TRACKED {
            self.pairs.retain(|_, pair| now - pair.last < PAIR_FORGET_SECS);
            while self.pairs.len() > MAX_TRACKED {
                let oldest = self.pairs.iter().min_by(|a, b| a.1.last.total_cmp(&b.1.last)).map(|(k, _)| k.clone());
                match oldest {
                    Some(key) => self.pairs.remove(&key),
                    None => break,
                };
            }
        }
    }

    /// Err(seconds left) while the pair waits out its delay.
    fn pair_wait(&mut self, key: &(String, String), now: f64) -> Result<(), u64> {
        let Some(pair) = self.pairs.get(key).copied() else { return Ok(()) };
        if now - pair.last >= PAIR_FORGET_SECS {
            self.pairs.remove(key);
            return Ok(());
        }
        let until = pair.last + pair_delay(pair.failures);
        if now < until {
            return Err((until - now).ceil().max(1.0) as u64);
        }
        Ok(())
    }
}

pub struct BruteForceProtector {
    state: Mutex<State>,
    audit: AuditLog,
}

impl BruteForceProtector {
    pub fn new(audit: AuditLog) -> Self {
        Self { state: Mutex::new(State::default()), audit }
    }

    /// (locked, seconds remaining)
    pub fn is_locked(&self, ip: &str) -> (bool, u64) {
        self.is_locked_at(ip, now())
    }

    fn is_locked_at(&self, ip: &str, now: f64) -> (bool, u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match state.lockouts.get(ip).copied() {
            Some(until) if now < until => (true, (until - now) as u64),
            Some(_) => {
                state.lockouts.remove(ip);
                (false, 0)
            }
            None => (false, 0),
        }
    }

    /// (just locked, lockout seconds)
    pub fn record_failure(&self, ip: &str) -> (bool, u64) {
        self.record_failure_at(ip, now())
    }

    fn record_failure_at(&self, ip: &str, now: f64) -> (bool, u64) {
        let locked = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.next_id += 1;
            let id = state.next_id;
            let attempts = state.attempts.entry(ip.to_string()).or_default();
            attempts.retain(|f| now - f.at < WINDOW_SECS);
            attempts.push(Failure { id, at: now, user: None });
            if attempts.len() >= MAX_ATTEMPTS {
                state.attempts.remove(ip);
                state.lockouts.insert(ip.to_string(), now + LOCKOUT_SECS);
                true
            } else {
                false
            }
        };
        if locked {
            self.audit_lockout(ip);
            return (true, LOCKOUT_SECS as u64);
        }
        (false, 0)
    }

    fn audit_lockout(&self, ip: &str) {
        self.audit.record("BRUTE_FORCE_LOCKOUT", &format!("IP locked for {}s after {} failed attempts", LOCKOUT_SECS as u64, MAX_ATTEMPTS), ip);
    }

    /// Takes one attempt for `ip`, counted as a failure now: Err(seconds left) when the address is
    /// locked. The attempt that reaches the limit locks the address for every later request.
    pub fn reserve(&self, ip: &str) -> Result<Attempt, u64> {
        self.reserve_at(ip, None, now())
    }

    /// [`Self::reserve`] for a check of `username`'s password or code: also Err(seconds left)
    /// while this (address, user name) pair waits out its delay, and the failure is the user's,
    /// which [`Self::succeed`] of the same user forgets.
    pub fn reserve_for(&self, ip: &str, username: &str) -> Result<Attempt, u64> {
        self.reserve_at(ip, Some(user_key(username)), now())
    }

    fn reserve_at(&self, ip: &str, user: Option<String>, now: f64) -> Result<Attempt, u64> {
        let attempt = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.prune(now);
            match state.lockouts.get(ip).copied() {
                Some(until) if now < until => return Err((until - now) as u64),
                Some(_) => {
                    state.lockouts.remove(ip);
                }
                None => {}
            }
            let pair_key = user.clone().map(|u| (ip.to_string(), u));
            if let Some(key) = &pair_key {
                state.pair_wait(key, now)?;
            }
            let pair_before = pair_key.map(|key| {
                let pair = state.pairs.entry(key).or_insert(Pair { failures: 0, last: now });
                let before = pair.last;
                pair.failures += 1;
                pair.last = now;
                before
            });
            state.next_id += 1;
            let id = state.next_id;
            let attempts = state.attempts.entry(ip.to_string()).or_default();
            attempts.retain(|f| now - f.at < WINDOW_SECS);
            attempts.push(Failure { id, at: now, user: user.clone() });
            let locked = if attempts.len() >= MAX_ATTEMPTS {
                let window = state.attempts.remove(ip);
                state.lockouts.insert(ip.to_string(), now + LOCKOUT_SECS);
                window
            } else {
                None
            };
            Attempt { ip: ip.to_string(), id, at: now, user, pair_before, locked }
        };
        if attempt.locked_now() {
            self.audit_lockout(ip);
        }
        Ok(attempt)
    }

    /// Gives an attempt back (the password was right, or the request was refused before the
    /// password was checked): the address counts as if it had never been taken. The other
    /// failures of the address stay.
    pub fn release(&self, attempt: Attempt) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::give_back(&mut state, &attempt);
    }

    /// A complete success of the user the attempt was reserved for: the attempt is given back and
    /// the earlier failures of that user name from that address are forgotten (with its delay).
    /// Failures of other names, and a lockout of the address, stay.
    pub fn succeed(&self, attempt: Attempt) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::give_back(&mut state, &attempt);
        let Some(user) = &attempt.user else { return };
        state.pairs.remove(&(attempt.ip.clone(), user.clone()));
        if let Some(window) = state.attempts.get_mut(&attempt.ip) {
            window.retain(|f| f.user.as_ref() != Some(user));
        }
    }

    fn give_back(state: &mut State, attempt: &Attempt) {
        if let (Some(user), Some(before)) = (&attempt.user, attempt.pair_before) {
            let key = (attempt.ip.clone(), user.clone());
            if let Some(pair) = state.pairs.get_mut(&key) {
                pair.failures = pair.failures.saturating_sub(1);
                if pair.failures == 0 {
                    state.pairs.remove(&key);
                } else if pair.last == attempt.at {
                    pair.last = before;
                }
            }
        }
        if let Some(window) = &attempt.locked {
            // the lockout this attempt started is lifted, unless a newer one replaced it
            if state.lockouts.get(&attempt.ip).is_some_and(|until| *until == attempt.at + LOCKOUT_SECS) {
                state.lockouts.remove(&attempt.ip);
                let rest = window.iter().filter(|f| f.id != attempt.id).cloned();
                state.attempts.entry(attempt.ip.clone()).or_default().extend(rest);
            }
            return;
        }
        if let Some(attempts) = state.attempts.get_mut(&attempt.ip) {
            attempts.retain(|f| f.id != attempt.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protector() -> BruteForceProtector {
        BruteForceProtector::new(AuditLog::new(&std::env::temp_dir().join("omnia-bf-test")))
    }

    fn reserve(p: &BruteForceProtector, ip: &str, user: &str, at: f64) -> Result<Attempt, u64> {
        p.reserve_at(ip, Some(user_key(user)), at)
    }

    #[test]
    fn fifth_failure_locks_for_fifteen_minutes() {
        let p = protector();
        for i in 0..4 {
            assert_eq!(p.record_failure_at("10.0.0.1", 1000.0 + i as f64), (false, 0));
        }
        assert_eq!(p.record_failure_at("10.0.0.1", 1004.0), (true, 900));
        assert_eq!(p.is_locked_at("10.0.0.1", 1005.0), (true, 899));
        assert_eq!(p.is_locked_at("10.0.0.1", 1904.5), (false, 0));
        assert_eq!(p.is_locked_at("10.0.0.2", 1005.0), (false, 0));
    }

    #[test]
    fn reserved_attempts_count_at_once_and_lock_the_fifth() {
        let p = protector();
        let taken: Vec<Attempt> = (0..5).map(|i| p.reserve_at("10.0.0.4", None, 1000.0 + i as f64).unwrap()).collect();
        assert!(taken[..4].iter().all(|a| !a.locked_now()));
        assert!(taken[4].locked_now(), "the fifth attempt locks before any password is checked");
        assert_eq!(p.reserve_at("10.0.0.4", None, 1005.0).unwrap_err(), 899);
        assert_eq!(p.is_locked_at("10.0.0.4", 1005.0), (true, 899));
    }

    #[test]
    fn a_released_attempt_is_given_back() {
        let p = protector();
        for i in 0..3 {
            p.reserve_at("10.0.0.5", None, 100.0 + i as f64).unwrap();
        }
        let right = p.reserve_at("10.0.0.5", None, 104.0).unwrap();
        p.release(right);
        assert!(!p.reserve_at("10.0.0.5", None, 105.0).unwrap().locked_now(), "four failures, not five");
        // the attempt that locked is given back: unlocked, four failures still counted
        let locking = p.reserve_at("10.0.0.5", None, 106.0).unwrap();
        assert!(locking.locked_now());
        p.release(locking);
        assert_eq!(p.is_locked_at("10.0.0.5", 107.0), (false, 0));
        assert!(p.reserve_at("10.0.0.5", None, 108.0).unwrap().locked_now());
    }

    #[test]
    fn old_failures_stop_counting() {
        let p = protector();
        for i in 0..4 {
            p.record_failure_at("10.0.0.3", i as f64);
        }
        for i in 0..4 {
            assert_eq!(p.record_failure_at("10.0.0.3", 700.0 + i as f64), (false, 0));
        }
    }

    /// Security test 2026-11-17, A2: guesses at one account, a good login of another account from
    /// the same address in between: the guesses still count and the fifth locks.
    #[test]
    fn a_success_of_another_user_never_clears_the_address() {
        let p = protector();
        let mut at = 1000.0;
        for _ in 0..2 {
            for _ in 0..2 {
                reserve(&p, "10.0.1.1", "admin", at).unwrap();
                at += 1.0;
            }
            let own = reserve(&p, "10.0.1.1", "viewer", at).unwrap();
            at += 1.0;
            p.succeed(own);
        }
        let fifth = reserve(&p, "10.0.1.1", "admin", at).unwrap();
        assert!(fifth.locked_now(), "four guesses at admin are still counted");
        // the lockout holds for every name, the viewer's too, and a success never lifts it
        assert!(reserve(&p, "10.0.1.1", "viewer", at + 1.0).is_err());
        assert!(p.is_locked_at("10.0.1.1", at + 1.0).0);
    }

    #[test]
    fn a_success_forgets_only_the_failures_of_the_same_user() {
        let p = protector();
        reserve(&p, "10.0.1.2", "other", 0.0).unwrap();
        reserve(&p, "10.0.1.2", "anna", 1.0).unwrap();
        reserve(&p, "10.0.1.2", "Anna", 2.0).unwrap();
        p.reserve_at("10.0.1.2", None, 3.0).unwrap();
        let right = reserve(&p, "10.0.1.2", "anna ", 4.0).unwrap();
        p.succeed(right);
        // "other" and the anonymous failure are left: two more fit before the lock
        assert!(!reserve(&p, "10.0.1.2", "x", 5.0).unwrap().locked_now());
        assert!(!reserve(&p, "10.0.1.2", "y", 6.0).unwrap().locked_now());
        assert!(reserve(&p, "10.0.1.2", "z", 7.0).unwrap().locked_now());
    }

    #[test]
    fn one_address_and_user_name_wait_a_growing_delay() {
        let p = protector();
        // the free failures, spread so the address limit is not what refuses
        for i in 0..FREE_PAIR_FAILURES {
            reserve(&p, "10.0.1.3", "admin", f64::from(i) * 700.0).unwrap();
        }
        let last = f64::from(FREE_PAIR_FAILURES - 1) * 700.0;
        assert_eq!(reserve(&p, "10.0.1.3", "admin", last + 1.0).unwrap_err(), 29);
        assert!(reserve(&p, "10.0.1.3", "someone", last + 1.0).is_ok(), "another name is not delayed");
        assert!(reserve(&p, "10.0.1.4", "admin", last + 1.0).is_ok(), "another address is not delayed");
        reserve(&p, "10.0.1.3", "admin", last + 30.0).unwrap();
        assert_eq!(reserve(&p, "10.0.1.3", "admin", last + 31.0).unwrap_err(), 59, "the delay doubled");
        assert_eq!(pair_delay(40), PAIR_MAX_DELAY_SECS);
        // a day without failures: forgotten
        assert!(reserve(&p, "10.0.1.3", "admin", last + 30.0 + PAIR_FORGET_SECS).is_ok());
    }

    #[test]
    fn a_released_pair_attempt_costs_no_delay_and_success_clears_the_delay() {
        let p = protector();
        // failures in separate windows: only the pair counts them all
        for i in 0..FREE_PAIR_FAILURES - 1 {
            reserve(&p, "10.0.1.6", "anna", f64::from(i) * 700.0).unwrap();
        }
        let t = f64::from(FREE_PAIR_FAILURES) * 700.0;
        let refused_early = reserve(&p, "10.0.1.6", "anna", t).unwrap();
        p.release(refused_early);
        assert!(reserve(&p, "10.0.1.6", "anna", t + 1.0).is_ok(), "the released try did not count");
        assert!(reserve(&p, "10.0.1.6", "anna", t + 2.0).is_err(), "all free failures used: delayed");
        let right = reserve(&p, "10.0.1.6", "anna", t + 40.0).unwrap();
        p.succeed(right);
        for i in 0..2 {
            assert!(reserve(&p, "10.0.1.6", "anna", t + 41.0 + f64::from(i)).is_ok(), "the delay was cleared");
        }
    }

    #[test]
    fn memory_is_capped() {
        let p = protector();
        for n in 0..MAX_TRACKED + 50 {
            let _ = reserve(&p, &format!("10.{}.{}.1", n / 256, n % 256), "admin", n as f64);
        }
        let _ = reserve(&p, "10.200.0.1", "admin", 1e6);
        let state = p.state.lock().unwrap();
        assert!(state.pairs.len() <= MAX_TRACKED + 1 && state.attempts.len() <= MAX_TRACKED + 1, "{} {}", state.pairs.len(), state.attempts.len());
    }
}
