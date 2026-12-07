// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The release fixtures in `tests/fixtures/updates/` were made by the release tool
//! (`backend/tools/release/`, see `test_release_tools.py --write-fixtures`) with a TEST key: they must
//! parse with the program's manifest parsers and verify with its signature check, so a release the
//! tool makes is a release the program accepts. The TEST key is `SigningKey::from_bytes(&[11; 32])`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use omnia_backend_rust::updates::manifest::{Manifest, RulesManifest, MANIFEST_FILE, RULES_MANIFEST_FILE, SIGNATURE_SUFFIX};
use omnia_backend_rust::updates::signing;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/updates").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

fn test_public_key() -> String {
    text("test_public_key.b64").trim().to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn test_key_is_the_documented_seed() {
    let public = STANDARD.encode(SigningKey::from_bytes(&[11u8; 32]).verifying_key().to_bytes());
    assert_eq!(public, test_public_key());
    assert_ne!(public, signing::RELEASE_PUBLIC_KEY_B64, "fixtures must never be signed with the real key");
}

#[test]
fn app_manifest_verifies_and_parses() {
    let bytes = fixture(MANIFEST_FILE);
    let sig = text(&format!("{MANIFEST_FILE}{SIGNATURE_SUFFIX}"));
    assert!(signing::verify_with_key(&test_public_key(), &bytes, &sig));
    assert!(!signing::verify(&bytes, &sig), "the real key must refuse a TEST signature");
    let manifest = Manifest::parse(&bytes, "1.2.0").expect("the tool's manifest parses");
    assert_eq!(manifest.channel, "stable");
    for platform in ["linux-x86_64", "windows-x86_64"] {
        let asset = manifest.asset_for(platform).expect("package listed");
        let package = fixture(&asset.file);
        assert_eq!(asset.size, package.len() as u64);
        assert_eq!(asset.sha256, sha256_hex(&package));
    }
    assert!(Manifest::parse(&bytes, "1.2.1").is_err());

    let mut tampered = bytes.clone();
    let at = tampered.iter().position(|&b| b == b'F').unwrap();
    tampered[at] = b'f';
    assert!(!signing::verify_with_key(&test_public_key(), &tampered, &sig));
}

#[test]
fn rules_manifest_and_bundle_verify_and_parse() {
    let bytes = fixture(RULES_MANIFEST_FILE);
    let sig = text(&format!("{RULES_MANIFEST_FILE}{SIGNATURE_SUFFIX}"));
    assert!(signing::verify_with_key(&test_public_key(), &bytes, &sig));
    let manifest = RulesManifest::parse(&bytes, "2026.12").expect("the tool's rules manifest parses");
    let bundle = fixture(&manifest.file);
    assert_eq!(manifest.size, bundle.len() as u64);
    assert_eq!(manifest.sha256, sha256_hex(&bundle));
    let bundle_sig = text(&format!("{}{SIGNATURE_SUFFIX}", manifest.file));
    assert!(signing::verify_with_key(&test_public_key(), &bundle, &bundle_sig));
    assert!(bundle.starts_with(b"OMNIARB1"));
}

#[test]
fn offline_bundle_of_the_tool_is_read_by_the_import() {
    use omnia_backend_rust::updates::import::bundle;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/updates/omnia-update-1.2.0-linux-x86_64.tar");
    let found = bundle::read(&path).expect("the tool's bundle is a well-formed bundle");
    assert_eq!(found.manifest, fixture(MANIFEST_FILE));
    assert_eq!(found.signature, fixture(&format!("{MANIFEST_FILE}{SIGNATURE_SUFFIX}")));
    assert_eq!(found.package_name, "omnia-1.2.0-linux-x86_64.zip");
    let copy = std::env::temp_dir().join(format!("omnia-fixture-bundle-{}.zip", std::process::id()));
    let _ = std::fs::remove_file(&copy);
    bundle::copy_package(&path, &found, &copy).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), fixture("omnia-1.2.0-linux-x86_64.zip"));
    let _ = std::fs::remove_file(&copy);
}
