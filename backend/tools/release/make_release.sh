#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Builds, packs and signs an Omnia release into dist/<version>/. Never publishes anything:
# publish_release.sh does that, only when asked. See docs/RELEASING.md.
#
#   backend/tools/release/make_release.sh <version> [--channel stable|beta] [--security]
#
# Environment:
#   OMNIA_RELEASE_KEY         private Ed25519 key (default ~/.config/omnia-release/omnia-release-ed25519.pem)
#   OMNIA_RELEASE_SKIP_BUILD  1 = do not run cargo, pack the binaries already in the target folder
#   CARGO_TARGET_DIR          where cargo puts the binaries (default backend/target)
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=release_common.sh
source "$ROOT/backend/tools/release/release_common.sh"

usage() {
    echo "usage: $0 <version> [--channel stable|beta] [--security]" >&2
    exit 2
}

VERSION=""
CHANNEL=""
SECURITY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --channel) [[ $# -ge 2 ]] || usage; CHANNEL="$2"; shift 2 ;;
        --security) SECURITY=1; shift ;;
        -h|--help) usage ;;
        -*) usage ;;
        *) [[ -z "$VERSION" ]] || usage; VERSION="$1"; shift ;;
    esac
done
[[ -n "$VERSION" ]] || usage

# Same rule as manifest::valid_version: MAJOR.MINOR.PATCH with an optional -beta.N / -rc.N suffix.
[[ "$VERSION" =~ ^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[A-Za-z0-9.]{1,20})?$ ]] \
    || die "'$VERSION' is not a valid version (MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-beta.N, no leading v)"
if [[ -z "$CHANNEL" ]]; then
    if [[ "$VERSION" == *-* ]]; then CHANNEL="beta"; else CHANNEL="stable"; fi
fi
[[ "$CHANNEL" == "stable" || "$CHANNEL" == "beta" ]] || die "channel must be stable or beta"
[[ "$CHANNEL" == "beta" || "$VERSION" != *-* ]] || die "a pre-release version ($VERSION) goes to the beta channel"

require_tools git openssl zip python3 sha256sum tar
require_clean_tree
tag_must_not_exist "v$VERSION"

CARGO_VERSION="$(sed -n '/^\[package\]/,/^\[/{s/^version = "\(.*\)"$/\1/p}' "$ROOT/backend/Cargo.toml" | head -n1)"
if [[ "$CARGO_VERSION" != "$VERSION" ]]; then
    die "backend/Cargo.toml says version $CARGO_VERSION, not $VERSION. Fix it with:
  sed -i 's/^version = \"$CARGO_VERSION\"/version = \"$VERSION\"/' backend/Cargo.toml && (cd backend && cargo update --workspace --offline) && git commit -am 'chore: release $VERSION'"
fi

NOTES="$TOOLS_DIR/release-notes/$VERSION.json"
"${LIB[@]}" check-notes "$NOTES" || die "fix $NOTES first"

KEY="${OMNIA_RELEASE_KEY:-$DEFAULT_KEY}"
check_release_key "$KEY"

OUT="$ROOT/dist/$VERSION"
[[ ! -e "$OUT" ]] || die "$OUT already exists; remove it to build $VERSION again"

WORK="$(mktemp -d)"
FINISHED=0
cleanup() {
    rm -rf "$WORK"
    if [[ "$FINISHED" -ne 1 ]]; then rm -rf "$OUT"; fi
}
trap cleanup EXIT

COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
EPOCH="$(git -C "$ROOT" log -1 --format=%ct HEAD)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/backend/target}"
[[ "$TARGET_DIR" == /* ]] || TARGET_DIR="$ROOT/backend/$TARGET_DIR"

# ---- build ---------------------------------------------------------------------------------------
# platform -> (cargo target triple or "" for the host, binary file name)
declare -A TRIPLE=([linux-x86_64]="" [windows-x86_64]="x86_64-pc-windows-gnu")
declare -A BINARY=([linux-x86_64]="omnia_backend_rust" [windows-x86_64]="omnia_backend_rust.exe")
ALL_PLATFORMS=(linux-x86_64 windows-x86_64 linux-aarch64 macos-x86_64 macos-aarch64)
PLATFORMS=()

binary_path() {
    local triple="${TRIPLE[$1]}"
    if [[ -n "$triple" ]]; then
        printf '%s/%s/release/%s' "$TARGET_DIR" "$triple" "${BINARY[$1]}"
    else
        printf '%s/release/%s' "$TARGET_DIR" "${BINARY[$1]}"
    fi
}

windows_toolchain() {
    command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || { echo "x86_64-w64-mingw32-gcc not installed"; return 1; }
    if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx x86_64-pc-windows-gnu; then
        echo "run: rustup target add x86_64-pc-windows-gnu"
        return 1
    fi
}

[[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]] || die "releases are built on Linux x86_64"
if [[ "${OMNIA_RELEASE_SKIP_BUILD:-0}" == "1" ]]; then
    info "OMNIA_RELEASE_SKIP_BUILD=1: packing the binaries already in $TARGET_DIR (no cargo build)"
    for platform in linux-x86_64 windows-x86_64; do
        if [[ -f "$(binary_path "$platform")" ]]; then PLATFORMS+=("$platform"); fi
    done
    [[ " ${PLATFORMS[*]} " == *" linux-x86_64 "* ]] || die "no Linux binary at $(binary_path linux-x86_64)"
else
    require_tools cargo
    info "building linux-x86_64 (cargo build --release --locked)"
    (cd "$ROOT/backend" && cargo build --release --locked)
    PLATFORMS+=(linux-x86_64)
    if reason="$(windows_toolchain)"; then
        info "building windows-x86_64 (--target x86_64-pc-windows-gnu)"
        (cd "$ROOT/backend" && cargo build --release --locked --target x86_64-pc-windows-gnu)
        PLATFORMS+=(windows-x86_64)
    else
        info "skipped windows-x86_64: $reason"
    fi
fi
for platform in "${ALL_PLATFORMS[@]}"; do
    [[ " ${PLATFORMS[*]} " == *" $platform "* ]] || info "skipped $platform: not built by this tool on this machine"
done

# ---- payload -------------------------------------------------------------------------------------
# Every PAYLOAD_PATHS entry but the binary comes from the committed tree (git archive of HEAD), so
# nothing untracked or ignored (caches, local data) can slip into a package.
PAYLOAD="$("${LIB[@]}" payload-paths "$ROOT/backend/src/updates/manifest.rs" "@BINARY@")" \
    || die "cannot read PAYLOAD_PATHS from backend/src/updates/manifest.rs"
mapfile -t TREE_PATHS < <(grep -vx '@BINARY@' <<<"$PAYLOAD")
[[ "${#TREE_PATHS[@]}" -gt 0 ]] || die "cannot read PAYLOAD_PATHS from backend/src/updates/manifest.rs"
for path in "${TREE_PATHS[@]}"; do
    [[ -n "$(git -C "$ROOT" ls-files -- "$path")" ]] || die "payload path $path has no committed files"
done
if git -C "$ROOT" ls-files -s -- "${TREE_PATHS[@]}" | grep -q '^120000'; then
    die "the payload contains symbolic links; installs refuse them"
fi
mkdir -p "$WORK/tree"
git -C "$ROOT" archive --format=tar HEAD -- "${TREE_PATHS[@]}" | tar -x -C "$WORK/tree"

mkdir -p "$OUT"
ASSET_ARGS=()
for platform in "${PLATFORMS[@]}"; do
    stage="$WORK/stage-$platform"
    cp -R "$WORK/tree" "$stage"
    cp "$(binary_path "$platform")" "$stage/${BINARY[$platform]}"
    chmod 755 "$stage/${BINARY[$platform]}"
    # fixed timestamps (the commit time) and sorted entries: the same commit gives the same zip
    find "$stage" -exec touch -h -d "@$EPOCH" {} +
    zip_name="omnia-$VERSION-$platform.zip"
    (cd "$stage" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | TZ=UTC zip -X -D -q -@ "$OUT/$zip_name")
    sha="$(sha256sum "$OUT/$zip_name" | cut -d' ' -f1)"
    ASSET_ARGS+=(--asset "$platform:$OUT/$zip_name:$sha")
    info "packed $zip_name ($(wc -c <"$OUT/$zip_name") bytes)"
done

# ---- manifest, signature, self-check -------------------------------------------------------------
SECURITY_ARG=()
[[ "$SECURITY" -eq 1 ]] && SECURITY_ARG=(--security)
MANIFEST="$OUT/omnia-manifest.json"
"${LIB[@]}" app-manifest --version "$VERSION" --channel "$CHANNEL" "${SECURITY_ARG[@]}" \
    --notes "$NOTES" --published-at "$(utc_now)" "${ASSET_ARGS[@]}" --out "$MANIFEST"
sign_file "$KEY" "$MANIFEST"
verify_with_embedded_key "$WORK" "$MANIFEST"
"${LIB[@]}" check-assets "$MANIFEST" >/dev/null
# one offline bundle per platform (manifest + signature + package) for servers without Internet
python3 "$TOOLS_DIR/offline_bundle.py" build "$OUT" >/dev/null || die "the offline bundles could not be built"

SUMS="$(cd "$OUT" && LC_ALL=C ls -1 | xargs sha256sum)"
printf '%s\n' "$SUMS" >"$OUT/SHA256SUMS"
printf 'kind=app\nversion=%s\ncommit=%s\nchannel=%s\nsecurity=%s\nplatforms=%s\nbuilt_at=%s\n' \
    "$VERSION" "$COMMIT" "$CHANNEL" "$SECURITY" "${PLATFORMS[*]}" "$(utc_now)" >"$OUT/BUILD_INFO"

FINISHED=1
info ""
info "release $VERSION ($CHANNEL$([[ "$SECURITY" -eq 1 ]] && echo ', security')) is ready in dist/$VERSION/ (signature verified)"
info "nothing was published. Next: backend/tools/release/publish_release.sh $VERSION"
