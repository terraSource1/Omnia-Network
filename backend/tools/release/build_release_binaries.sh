#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Builds the release binaries of the committed HEAD from a clean copy in a temporary folder, with
# the build paths remapped, so no path of the build machine (home folder, checkout, cargo cache)
# ends up in them. make_release.sh runs it; it can also run alone first, and then
# `OMNIA_RELEASE_SKIP_BUILD=1 make_release.sh <version>` packs and signs what it built.
#
#   backend/tools/release/build_release_binaries.sh
#
# Builds Linux x86_64 and, with the mingw toolchain, the Windows x86_64 server and endpoint agent
# (the agent goes into the Windows install kit). Writes $CARGO_TARGET_DIR/omnia-release-build.txt
# (commit and platforms), which make_release.sh checks.
#
# Environment:
#   CARGO_TARGET_DIR  where cargo puts the binaries (default backend/target)
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=release_common.sh
source "$ROOT/backend/tools/release/release_common.sh"

require_tools git cargo rustc
require_clean_tree
[[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]] || die "releases are built on Linux x86_64"

COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/backend/target}"
[[ "$TARGET_DIR" == /* ]] || TARGET_DIR="$ROOT/backend/$TARGET_DIR"
mkdir -p "$TARGET_DIR"
STAMP="$TARGET_DIR/omnia-release-build.txt"
rm -f "$STAMP"

windows_toolchain() {
    command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || { echo "x86_64-w64-mingw32-gcc not installed"; return 1; }
    if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx x86_64-pc-windows-gnu; then
        echo "run: rustup target add x86_64-pc-windows-gnu"
        return 1
    fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/src"
info "copying commit $COMMIT to a temporary folder"
git clone -q --shared --no-checkout "$ROOT" "$SRC"
git -C "$SRC" checkout -q --detach "$COMMIT"

# Paths in panic messages and debug info become /omnia, /cargo, /target and /rustc. The separator
# of CARGO_ENCODED_RUSTFLAGS (0x1f) keeps paths with spaces intact; RUSTFLAGS would be ignored.
REMAP=(
    "--remap-path-prefix=$SRC=/omnia"
    "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
    "--remap-path-prefix=$TARGET_DIR=/target"
    "--remap-path-prefix=$(rustc --print sysroot)=/rustc"
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${REMAP[*]}")"
export CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR="$TARGET_DIR"
unset RUSTFLAGS

PLATFORMS=(linux-x86_64)
info "building linux-x86_64 (cargo build --release --locked)"
(cd "$SRC/backend" && cargo build --release --locked)
if reason="$(windows_toolchain)"; then
    info "building windows-x86_64 server and endpoint agent (--target x86_64-pc-windows-gnu)"
    (cd "$SRC/backend" && cargo build --release --locked --target x86_64-pc-windows-gnu)
    (cd "$SRC/agent/omnia-agent" && cargo build --release --locked --target x86_64-pc-windows-gnu)
    PLATFORMS+=(windows-x86_64)
else
    info "skipped windows-x86_64: $reason"
fi

printf 'commit=%s\nplatforms=%s\n' "$COMMIT" "${PLATFORMS[*]}" >"$STAMP"
info "built ${PLATFORMS[*]} for commit $COMMIT in $TARGET_DIR"
