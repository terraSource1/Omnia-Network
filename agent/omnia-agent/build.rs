// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Compiles in the Omnia release public keys (threat T-014): the agent trusts the same release key
//! and reserve key as the server, read from `backend/src/updates/signing.rs`, the one place the
//! maintainer edits them (the release tools read them there too). The build fails when the
//! release key cannot be found, so an agent never ships without it.

use std::path::PathBuf;

/// The value of `pub const NAME: &str = "...";` in `text` (the pattern of `release_lib.py rust-const`).
fn rust_const(text: &str, name: &str) -> Option<String> {
    let start = format!("pub const {name}: &str = \"");
    let at = text.find(&start)? + start.len();
    let end = text[at..].find("\";")?;
    let value = &text[at..at + end];
    value.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)).then(|| value.to_string())
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let signing = manifest.join("..").join("..").join("backend").join("src").join("updates").join("signing.rs");
    println!("cargo:rerun-if-changed={}", signing.display());
    let text = std::fs::read_to_string(&signing).unwrap_or_else(|e| panic!("{} not readable: {e}", signing.display()));
    let release = rust_const(&text, "RELEASE_PUBLIC_KEY_B64").filter(|k| !k.is_empty()).expect("RELEASE_PUBLIC_KEY_B64 not found in backend/src/updates/signing.rs");
    let reserve = rust_const(&text, "RELEASE_RESERVE_PUBLIC_KEY_B64").unwrap_or_default();
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("release_keys.rs");
    let code = format!(
        "/// Public half of the Omnia release key (raw 32 bytes, base64), from backend/src/updates/signing.rs.\n\
         pub const RELEASE_PUBLIC_KEY_B64: &str = \"{release}\";\n\
         /// Public half of the reserve release key, or empty while its slot in signing.rs is empty.\n\
         pub const RELEASE_RESERVE_PUBLIC_KEY_B64: &str = \"{reserve}\";\n"
    );
    std::fs::write(&out, code).unwrap_or_else(|e| panic!("{} not written: {e}", out.display()));
}
