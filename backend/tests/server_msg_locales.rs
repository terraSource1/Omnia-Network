// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Every code the backend can send as a translatable text (`Msg::new("...")`, backend/src/server_msg.rs)
//! has a `server_msg.<code>` text in all five locales, with the same placeholders in each language,
//! and no `server_msg.*` key is left without a code that sends it.

use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const LANGUAGES: [&str; 5] = ["it", "de", "en", "fr", "es"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable source folder").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn emitted_codes() -> BTreeSet<String> {
    let call = Regex::new(r#"Msg::new\("([^"]+)"\)"#).unwrap();
    let mut files = Vec::new();
    rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    files
        .iter()
        .flat_map(|file| {
            let source = std::fs::read_to_string(file).unwrap();
            call.captures_iter(&source).map(|c| c[1].to_string()).collect::<Vec<_>>()
        })
        .collect()
}

fn locale(lang: &str) -> serde_json::Map<String, Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../frontend/js/locales/{lang}.json"));
    match serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap() {
        Value::Object(map) => map,
        _ => panic!("{} is not an object", path.display()),
    }
}

fn placeholders(text: &str) -> BTreeSet<String> {
    Regex::new(r"\{(\w+)\}").unwrap().captures_iter(text).map(|c| c[1].to_string()).collect()
}

#[test]
fn every_emitted_code_is_translated_in_all_languages() {
    let codes = emitted_codes();
    assert!(codes.len() > 50, "the source scan found only {} codes", codes.len());
    let locales: Vec<_> = LANGUAGES.iter().map(|l| (*l, locale(l))).collect();
    let mut problems = Vec::new();
    for code in &codes {
        let key = format!("server_msg.{code}");
        let texts: Vec<(&str, Option<&str>)> = locales.iter().map(|(lang, map)| (*lang, map.get(&key).and_then(Value::as_str))).collect();
        for (lang, text) in &texts {
            if text.is_none_or(|t| t.trim().is_empty()) {
                problems.push(format!("{key}: missing in {lang}"));
            }
        }
        let sets: Vec<_> = texts.iter().filter_map(|(lang, text)| text.map(|t| (*lang, placeholders(t)))).collect();
        if let Some((_, first)) = sets.first() {
            for (lang, set) in &sets {
                if set != first {
                    problems.push(format!("{key}: placeholders of {lang} {set:?} differ from it {first:?}"));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn no_server_msg_key_is_left_without_a_code() {
    let codes = emitted_codes();
    for lang in LANGUAGES {
        let stale: Vec<_> = locale(lang)
            .keys()
            .filter_map(|k| k.strip_prefix("server_msg."))
            .filter(|code| !codes.contains(*code))
            .map(str::to_string)
            .collect();
        assert!(stale.is_empty(), "{lang}: server_msg keys no code sends: {stale:?}");
    }
}
