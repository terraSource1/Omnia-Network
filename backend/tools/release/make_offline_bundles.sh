#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Builds the offline bundles of an app release folder made by make_release.sh (which already builds
# them): one `omnia-update-<version>-<platform>.tar` per package, for servers without Internet. Use it
# for a release folder made before bundles existed. It verifies the signature with the key in
# signing.rs and every package against the manifest first, then rewrites SHA256SUMS. Never
# publishes anything. See docs/RELEASING.md.
#
#   backend/tools/release/make_offline_bundles.sh <version>
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=release_common.sh
source "$ROOT/backend/tools/release/release_common.sh"

[[ $# -eq 1 && "$1" != -* ]] || { echo "usage: $0 <version>" >&2; exit 2; }
VERSION="$1"
[[ "$VERSION" =~ ^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[A-Za-z0-9.]{1,20})?$ ]] || die "'$VERSION' is not a valid version (no leading v)"
require_tools openssl python3 sha256sum

DIR="$ROOT/dist/$VERSION"
MANIFEST="$DIR/omnia-manifest.json"
[[ -f "$MANIFEST" && -f "$MANIFEST.sig" ]] || die "$DIR is not a finished app release; build it with make_release.sh"
[[ "$("${LIB[@]}" manifest-get "$MANIFEST" version)" == "$VERSION" ]] || die "the manifest in $DIR is not for $VERSION"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
verify_with_embedded_key "$WORK" "$MANIFEST"
"${LIB[@]}" check-assets "$MANIFEST" >/dev/null || die "the files in $DIR do not match the manifest"
python3 "$TOOLS_DIR/offline_bundle.py" build "$DIR" || die "the offline bundles could not be built"

SUMS="$(cd "$DIR" && LC_ALL=C ls -1 | grep -vx -e SHA256SUMS -e BUILD_INFO -e github-notes.md | xargs sha256sum)"
printf '%s\n' "$SUMS" >"$DIR/SHA256SUMS"
info "offline bundles of $VERSION are ready in dist/$VERSION/ (nothing was published)"
