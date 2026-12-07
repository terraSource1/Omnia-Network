#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Packs backend/rules/yara/ into one signed rules bundle in dist/rules-<YYYY.MM>/, plus
# omnia-rules-<YYYY.MM>.tar (the bundle and its signature) for servers without internet, which an
# Admin imports by hand. Never publishes anything: publish_release.sh rules-<YYYY.MM> does that,
# only when asked. See docs/RELEASING.md.
#
#   backend/tools/release/make_rules_release.sh <YYYY.MM | YYYY.MM.N>
#
# Environment:
#   OMNIA_RELEASE_KEY  private Ed25519 key (default ~/.config/omnia-release/omnia-release-ed25519.pem)
#   OMNIA_PACK_RULES   the packer to run (default backend/tools/release/pack_rules.py); it is called as
#                      python3 <packer> --version <ver> --rules-dir <dir> --out <bundle file>
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=release_common.sh
source "$ROOT/backend/tools/release/release_common.sh"

[[ $# -eq 1 && "$1" != -* ]] || { echo "usage: $0 <YYYY.MM | YYYY.MM.N>" >&2; exit 2; }
VERSION="$1"
[[ "$VERSION" =~ ^[0-9]{4}\.[0-9]{2}(\.[0-9]{1,4})?$ ]] \
    || die "'$VERSION' is not a rules version (YYYY.MM, or YYYY.MM.N for a second bundle in a month)"

require_tools git openssl python3 sha256sum
require_clean_tree
tag_must_not_exist "rules-$VERSION"

PACKER="${OMNIA_PACK_RULES:-$TOOLS_DIR/pack_rules.py}"
[[ -f "$PACKER" ]] || die "rules packer not found: $PACKER"
RULES_DIR="$ROOT/backend/rules/yara"
[[ -d "$RULES_DIR" ]] || die "$RULES_DIR is missing"

KEY="${OMNIA_RELEASE_KEY:-$DEFAULT_KEY}"
check_release_key "$KEY"

OUT="$ROOT/dist/rules-$VERSION"
[[ ! -e "$OUT" ]] || die "$OUT already exists; remove it to pack $VERSION again"

WORK="$(mktemp -d)"
FINISHED=0
cleanup() {
    rm -rf "$WORK"
    if [[ "$FINISHED" -ne 1 ]]; then rm -rf "$OUT"; fi
}
trap cleanup EXIT

mkdir -p "$OUT"
BUNDLE="$OUT/omnia-rules-$VERSION.bundle"
python3 "$PACKER" --version "$VERSION" --rules-dir "$RULES_DIR" --out "$BUNDLE" >&2 || die "the rules packer failed"
[[ -s "$BUNDLE" ]] || die "the rules packer wrote no bundle"

MANIFEST="$OUT/omnia-rules-manifest.json"
"${LIB[@]}" rules-manifest --version "$VERSION" --bundle "$BUNDLE" --published-at "$(utc_now)" --out "$MANIFEST"
sign_file "$KEY" "$BUNDLE"
sign_file "$KEY" "$MANIFEST"
verify_with_embedded_key "$WORK" "$BUNDLE" "$MANIFEST"
"${LIB[@]}" check-assets "$MANIFEST" >/dev/null
# the offline import file: exactly the signed bundle and its .sig (Updates page, "from file")
python3 "$TOOLS_DIR/make_offline_tar.py" --out "$OUT/omnia-rules-$VERSION.tar" "$BUNDLE" "$BUNDLE.sig" \
    || die "the offline rules file could not be written"

SUMS="$(cd "$OUT" && LC_ALL=C ls -1 | xargs sha256sum)"
printf '%s\n' "$SUMS" >"$OUT/SHA256SUMS"
printf 'kind=rules\nversion=%s\ncommit=%s\nbuilt_at=%s\n' \
    "$VERSION" "$(git -C "$ROOT" rev-parse HEAD)" "$(utc_now)" >"$OUT/BUILD_INFO"

FINISHED=1
info ""
info "rules bundle $VERSION is ready in dist/rules-$VERSION/ (signatures verified)"
info "nothing was published. Next: backend/tools/release/publish_release.sh rules-$VERSION"
