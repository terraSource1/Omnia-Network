// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Every `OMNIA_*` name in `backend/src` must appear in `docs/CONFIGURATION.md` (ADR 0001, section 5).

use regex::Regex;
use std::collections::BTreeSet;
use std::path::Path;

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn names_in(text: &str) -> BTreeSet<String> {
    Regex::new(r"OMNIA_[A-Z0-9_]+").unwrap().find_iter(text).map(|m| m.as_str().to_string()).collect()
}

#[test]
fn every_omnia_name_in_the_code_is_in_the_configuration_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let documented = names_in(&std::fs::read_to_string(root.parent().unwrap().join("docs/CONFIGURATION.md")).expect("docs/CONFIGURATION.md"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() > 100, "the scan found only {} source files", files.len());
    let mut missing = BTreeSet::new();
    for file in files {
        for name in names_in(&std::fs::read_to_string(&file).unwrap()) {
            if !documented.contains(&name) {
                missing.insert(format!("{name} ({})", file.strip_prefix(root).unwrap().display()));
            }
        }
    }
    assert!(missing.is_empty(), "not in docs/CONFIGURATION.md: {missing:#?}");
}

#[test]
fn the_documented_switches_match_the_ones_the_code_logs() {
    let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("docs/CONFIGURATION.md")).unwrap();
    for (name, _) in omnia_backend_rust::util_parse::SWITCHES {
        assert!(doc.contains(&format!("`{name}`")), "{name} is a switch but has no row");
    }
}
