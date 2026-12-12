// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Folder scan: every regular file under the chosen folders is hashed (SHA-256, streamed) and
//! matched against the bundle's hash list, and YARA-scanned when it is small enough. Files are
//! only read: never opened by another program, never moved, changed or deleted. Symbolic links
//! and junctions are not followed. The scan sleeps a little after each file to keep CPU low.

use crate::bundle::{self, Bundle};
use crate::protocol::ScanHit;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const READ_CHUNK: usize = 64 * 1024;
const MAX_DEPTH: usize = 64;
/// Hits reported per scan at most.
pub const MAX_HITS: usize = 1000;
const PATH_MAX_CHARS: usize = 1024;

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_yara_file_bytes: u64,
    pub max_files: u64,
    pub pause_per_file: Duration,
    /// Checked before every file: set by the service on Stop/Shutdown.
    pub stop: Option<Arc<AtomicBool>>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    pub scanned: u64,
    pub skipped: u64,
    pub hits: Vec<ScanHit>,
    /// The scan was cut short by a stop request (the results are partial).
    pub stopped: bool,
}

/// The bundle prepared for scanning: the hash set and (with the `yara` feature) compiled rules.
pub struct Scanner {
    hashes: HashSet<[u8; 32]>,
    #[cfg(feature = "yara")]
    rules: Option<yara_x::Rules>,
}

impl Scanner {
    pub fn new(bundle: &Bundle) -> Scanner {
        Scanner {
            hashes: bundle::hash_set(bundle),
            #[cfg(feature = "yara")]
            rules: compile(bundle),
        }
    }

    pub fn yara_enabled(&self) -> bool {
        #[cfg(feature = "yara")]
        return self.rules.is_some();
        #[cfg(not(feature = "yara"))]
        false
    }

    /// Scans every folder in `roots`.
    pub fn scan(&self, roots: &[PathBuf], limits: &Limits) -> Outcome {
        self.scan_with(roots, limits, &mut || {})
    }

    /// [`Self::scan`], calling `tick` after every file: a long scan must not stop the heartbeat
    /// (Omnia would report a silent server, 2026-12-12).
    pub fn scan_with(&self, roots: &[PathBuf], limits: &Limits, tick: &mut dyn FnMut()) -> Outcome {
        let mut outcome = Outcome::default();
        #[cfg(feature = "yara")]
        let mut yara = self.rules.as_ref().map(|r| {
            let mut s = yara_x::Scanner::new(r);
            s.set_timeout(Duration::from_secs(10));
            s
        });
        let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                outcome.skipped += 1;
                continue;
            };
            for entry in entries.flatten() {
                if outcome.scanned + outcome.skipped >= limits.max_files {
                    return outcome;
                }
                if limits.stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
                    outcome.stopped = true;
                    return outcome;
                }
                let Ok(kind) = entry.file_type() else { continue };
                let path = entry.path();
                if kind.is_symlink() {
                    continue;
                }
                if kind.is_dir() {
                    if depth < MAX_DEPTH {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if !kind.is_file() {
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
                if size > limits.max_file_bytes {
                    outcome.skipped += 1;
                    continue;
                }
                let Some((digest, small)) = read_file(&path, limits.max_yara_file_bytes) else {
                    outcome.skipped += 1;
                    continue;
                };
                outcome.scanned += 1;
                let sha = hex::encode(digest);
                let mut rule_ids = Vec::new();
                if self.hashes.contains(&digest) {
                    rule_ids.push("sha256".to_string());
                }
                #[cfg(feature = "yara")]
                if let (Some(scanner), Some(bytes)) = (yara.as_mut(), small.as_ref()) {
                    if let Ok(results) = scanner.scan(bytes) {
                        for rule in results.matching_rules().take(5) {
                            rule_ids.push(format!("yara:{}.{}", rule.namespace(), rule.identifier()));
                        }
                    }
                }
                #[cfg(not(feature = "yara"))]
                let _ = small;
                for rule_id in rule_ids {
                    if outcome.hits.len() < MAX_HITS {
                        outcome.hits.push(ScanHit { path: shown_path(&path), rule_id, sha256: sha.clone(), size, detected_at: now() });
                    }
                }
                if !limits.pause_per_file.is_zero() {
                    std::thread::sleep(limits.pause_per_file);
                }
                tick();
            }
        }
        outcome
    }
}

#[cfg(feature = "yara")]
fn compile(bundle: &Bundle) -> Option<yara_x::Rules> {
    if bundle.yara.is_empty() {
        return None;
    }
    let mut compiler = yara_x::Compiler::new();
    let mut added = 0;
    for (i, file) in bundle.yara.iter().enumerate() {
        compiler.new_namespace(&format!("r{i}"));
        if compiler.add_source(file.text.as_str()).is_ok() {
            added += 1;
        }
    }
    (added > 0).then(|| compiler.build())
}

/// SHA-256 of a file read in chunks, and its bytes when not larger than `keep_up_to`.
fn read_file(path: &Path, keep_up_to: u64) -> Option<([u8; 32], Option<Vec<u8>>)> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut kept: Option<Vec<u8>> = Some(Vec::new());
    let mut buf = vec![0u8; READ_CHUNK];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(k) = kept.as_mut() {
            if (k.len() + n) as u64 > keep_up_to {
                kept = None;
            } else {
                k.extend_from_slice(&buf[..n]);
            }
        }
    }
    Some((hasher.finalize().into(), kept))
}

fn shown_path(path: &Path) -> String {
    path.to_string_lossy().chars().take(PATH_MAX_CHARS).collect()
}

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::RuleFile;

    /// The EICAR test string, assembled at test time (never stored whole in the source).
    fn eicar() -> Vec<u8> {
        let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"];
        parts.concat().into_bytes()
    }

    fn limits() -> Limits {
        Limits { max_file_bytes: 1 << 20, max_yara_file_bytes: 1 << 16, max_files: 10_000, pause_per_file: Duration::ZERO, stop: None }
    }

    fn tree(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("omnia-agent-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub/deeper")).unwrap();
        std::fs::write(root.join("clean.txt"), b"hello").unwrap();
        std::fs::write(root.join("sub/deeper/eicar.com"), eicar()).unwrap();
        std::fs::write(root.join("sub/big.bin"), vec![0u8; 2 << 20]).unwrap();
        root
    }

    #[test]
    fn hash_list_matches_find_the_file_and_never_touch_it() {
        let root = tree("hash");
        let eicar_sha = hex::encode(Sha256::digest(eicar()));
        let bundle = Bundle { format: 1, version: "t".into(), created_at: 0.0, yara: vec![], sha256: vec![eicar_sha.clone()] };
        let outcome = Scanner::new(&bundle).scan(std::slice::from_ref(&root), &limits());
        assert_eq!(outcome.scanned, 2);
        assert_eq!(outcome.skipped, 1, "the file over the size limit");
        assert_eq!(outcome.hits.len(), 1);
        assert_eq!(outcome.hits[0].rule_id, "sha256");
        assert_eq!(outcome.hits[0].sha256, eicar_sha);
        assert!(outcome.hits[0].path.ends_with("eicar.com"));
        assert_eq!(std::fs::read(root.join("sub/deeper/eicar.com")).unwrap(), eicar(), "reported, not removed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_scan_ticks_after_every_scanned_file_so_the_heartbeat_keeps_going() {
        let root = tree("tick");
        let bundle = Bundle { format: 1, version: "t".into(), created_at: 0.0, yara: vec![], sha256: vec![] };
        let mut ticks = 0;
        let outcome = Scanner::new(&bundle).scan_with(std::slice::from_ref(&root), &limits(), &mut || ticks += 1);
        assert_eq!(ticks, outcome.scanned);
        assert!(ticks > 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "yara")]
    #[test]
    fn yara_rules_from_the_bundle_find_eicar() {
        let root = tree("yara");
        let rule = "rule eicar_test_file { strings: $e = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\" condition: $e }";
        let bundle = Bundle { format: 1, version: "t".into(), created_at: 0.0, yara: vec![RuleFile { name: "e.yara".into(), text: rule.into() }], sha256: vec![] };
        let scanner = Scanner::new(&bundle);
        assert!(scanner.yara_enabled());
        let outcome = scanner.scan(std::slice::from_ref(&root), &limits());
        assert_eq!(outcome.hits.len(), 1);
        assert_eq!(outcome.hits[0].rule_id, "yara:r0.eicar_test_file");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_file_limit_stops_the_scan_and_links_are_not_followed() {
        let root = tree("limit");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();
        let bundle = Bundle { format: 1, version: "t".into(), created_at: 0.0, yara: vec![RuleFile { name: "x".into(), text: "not yara".into() }], sha256: vec![] };
        let outcome = Scanner::new(&bundle).scan(std::slice::from_ref(&root), &Limits { max_files: 1, ..limits() });
        assert_eq!(outcome.scanned + outcome.skipped, 1);
        let all = Scanner::new(&bundle).scan(std::slice::from_ref(&root), &limits());
        assert_eq!(all.scanned, 2, "nothing under the /etc link was read");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stop_request_ends_the_scan_before_the_next_file() {
        let root = tree("stop");
        let bundle = Bundle { format: 1, version: "t".into(), created_at: 0.0, yara: vec![], sha256: vec![] };
        let stop = Arc::new(AtomicBool::new(true));
        let outcome = Scanner::new(&bundle).scan(std::slice::from_ref(&root), &Limits { stop: Some(stop), ..limits() });
        assert!(outcome.stopped);
        assert_eq!(outcome.scanned + outcome.skipped, 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
