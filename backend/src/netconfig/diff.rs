// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Unified diff between two stored versions, computed on request on the lines diffs show
//! (`redact::for_diff`: noise dropped, who/when stamps kept).
//!
//! The `similar` crate (Apache-2.0, no dependencies) does the line diff: Myers in linear space, a
//! deadline that bounds the CPU time of a pathological pair (then a coarser but still correct diff),
//! and the unified format with hunks and 3 lines of context. Both inputs are at most 1 MiB.

use super::redact::for_diff;
use similar::{Algorithm, ChangeTag, TextDiff};
use std::time::Duration;

/// Longest a single diff may compute before falling back to a coarser result.
const DEADLINE: Duration = Duration::from_secs(2);
const CONTEXT_LINES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub unified: String,
    pub added: i64,
    pub removed: i64,
}

/// The diff from `old` to `new` (stored contents), with `---`/`+++` labels.
pub fn unified(old: &str, new: &str, old_label: &str, new_label: &str) -> Diff {
    let (old, new) = (for_diff(old), for_diff(new));
    let diff = TextDiff::configure().algorithm(Algorithm::Myers).timeout(DEADLINE).diff_lines(old.as_str(), new.as_str());
    let (mut added, mut removed) = (0i64, 0i64);
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    let unified = if added == 0 && removed == 0 {
        String::new()
    } else {
        diff.unified_diff().context_radius(CONTEXT_LINES).header(old_label, new_label).to_string()
    };
    Diff { unified, added, removed }
}

/// Only the line counts (stored with each new version).
pub fn counts(old: &str, new: &str) -> (i64, i64) {
    let d = unified(old, new, "", "");
    (d.added, d.removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_line_is_one_removal_and_one_addition_with_context() {
        let old = "hostname r1\ninterface Gi0/1\n description uplink\n shutdown\n!\nend\n";
        let new = "hostname r1\ninterface Gi0/1\n description uplink\n no shutdown\n!\nend\n";
        let d = unified(old, new, "version 1", "version 2");
        assert_eq!((d.added, d.removed), (1, 1));
        assert!(d.unified.starts_with("--- version 1\n+++ version 2\n@@ "), "{}", d.unified);
        assert!(d.unified.contains("\n- shutdown\n+ no shutdown\n"), "{}", d.unified);
        assert!(d.unified.contains("\n  description uplink\n"), "context kept");
    }

    #[test]
    fn noise_is_not_a_change_and_stamps_are_shown() {
        let old = "Current configuration : 10 bytes\n! Last configuration change at 10:00 by admin\nhostname r1\n";
        let new = "Current configuration : 12 bytes\n! Last configuration change at 11:00 by bob\nhostname r1\n";
        let d = unified(old, new, "a", "b");
        assert_eq!((d.added, d.removed), (1, 1));
        assert!(d.unified.contains("+! Last configuration change at 11:00 by bob") && !d.unified.contains("bytes"));
        assert_eq!(unified(old, old, "a", "b"), Diff { unified: String::new(), added: 0, removed: 0 });
        assert_eq!(counts("", "a\nb\n"), (2, 0));
    }
}
