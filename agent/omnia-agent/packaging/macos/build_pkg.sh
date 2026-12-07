#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Builds the Omnia agent installer for macOS (run on a Mac with Rust and the Xcode command line tools).
#
#   agent/omnia-agent/packaging/macos/build_pkg.sh            # this Mac's architecture
#   agent/omnia-agent/packaging/macos/build_pkg.sh universal  # Apple silicon + Intel in one binary
#
# Output: agent/omnia-agent/target/omnia-agent-<version>.pkg
# The .pkg installs /usr/local/bin/omnia-agent, the launchd file, uninstall.sh and the licence files
# (LICENSE, NOTICE, THIRD_PARTY_NOTICES.md) in /usr/local/share/omnia-agent/ and creates the
# private data folder. It does NOT enrol, does NOT load the daemon and changes no setting. Signed only when OMNIA_PKG_SIGN names a "Developer ID
# Installer" identity of the keychain (not notarized). Sign the .pkg on the Omnia server as well
# (`omnia_backend_rust sign omnia-agent-<version>.pkg`) so the Admin can check it before deploying.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
CRATE=$(cd "$HERE/../.." && pwd)
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$CRATE/Cargo.toml" | head -n 1)
[ -n "$VERSION" ] || { echo "version not found in Cargo.toml" >&2; exit 1; }

cd "$CRATE"
if [ "${1:-}" = "universal" ]; then
    rustup target add aarch64-apple-darwin x86_64-apple-darwin
    cargo build --release --locked --target aarch64-apple-darwin
    cargo build --release --locked --target x86_64-apple-darwin
    BIN="$CRATE/target/universal/omnia-agent"
    mkdir -p "$CRATE/target/universal"
    lipo -create -output "$BIN" target/aarch64-apple-darwin/release/omnia-agent target/x86_64-apple-darwin/release/omnia-agent
else
    cargo build --release --locked
    BIN="$CRATE/target/release/omnia-agent"
fi

ROOT="$CRATE/target/pkgroot"
rm -rf "$ROOT"
install -d "$ROOT/usr/local/bin" "$ROOT/usr/local/share/omnia-agent"
install -m 0755 "$BIN" "$ROOT/usr/local/bin/omnia-agent"
install -m 0644 "$HERE/org.omnia-network.agent.plist" "$ROOT/usr/local/share/omnia-agent/"
install -m 0755 "$HERE/uninstall.sh" "$ROOT/usr/local/share/omnia-agent/"
install -m 0644 "$CRATE/../../docs/AGENT.md" "$ROOT/usr/local/share/omnia-agent/"
install -m 0644 "$CRATE/../../LICENSE" "$ROOT/usr/local/share/omnia-agent/"
install -m 0644 "$CRATE/../../NOTICE" "$ROOT/usr/local/share/omnia-agent/"
install -m 0644 "$CRATE/../../THIRD_PARTY_NOTICES.md" "$ROOT/usr/local/share/omnia-agent/"
chmod 0755 "$HERE/scripts/postinstall"

OUT="$CRATE/target/omnia-agent-$VERSION.pkg"
set -- --root "$ROOT" --identifier org.omnia-network.agent --version "$VERSION" \
    --scripts "$HERE/scripts" --install-location / --ownership recommended
if [ -n "${OMNIA_PKG_SIGN:-}" ]; then
    set -- "$@" --sign "$OMNIA_PKG_SIGN"
fi
pkgbuild "$@" "$OUT"
shasum -a 256 "$OUT"
echo "Built $OUT (not enrolled, daemon not loaded on install)."
