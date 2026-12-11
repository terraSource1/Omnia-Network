#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Prints the exact `gh release create` command for a release built by make_release.sh (app) or
# make_rules_release.sh (rules); runs it only with --yes. Before printing, it checks again that every
# signature verifies with the key in signing.rs and every file matches its manifest: an unsigned or
# altered release is never offered for publishing. See docs/RELEASING.md.
#
#   backend/tools/release/publish_release.sh <version | rules-YYYY.MM> [--yes]
#
# Environment: OMNIA_UPDATE_REPO (owner/name) overrides the repository of releases.rs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=release_common.sh
source "$ROOT/backend/tools/release/release_common.sh"

usage() {
    echo "usage: $0 <version | rules-YYYY.MM> [--yes]" >&2
    exit 2
}

NAME=""
YES=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --yes) YES=1; shift ;;
        -*) usage ;;
        *) [[ -z "$NAME" ]] || usage; NAME="$1"; shift ;;
    esac
done
[[ -n "$NAME" ]] || usage

require_tools git openssl python3
if [[ "$NAME" == rules-* ]]; then
    [[ "$NAME" =~ ^rules-[0-9]{4}\.[0-9]{2}(\.[0-9]{1,4})?$ ]] || die "'$NAME' is not a rules release name"
    KIND=rules
    VERSION="${NAME#rules-}"
    TAG="$NAME"
    DIR="$ROOT/dist/$NAME"
    MANIFEST="$DIR/omnia-rules-manifest.json"
else
    [[ "$NAME" =~ ^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-[A-Za-z0-9.]{1,20})?$ ]] || die "'$NAME' is not a valid version (no leading v)"
    KIND=app
    VERSION="$NAME"
    TAG="v$NAME"
    DIR="$ROOT/dist/$NAME"
    MANIFEST="$DIR/omnia-manifest.json"
fi
[[ -f "$MANIFEST" && -f "$DIR/BUILD_INFO" ]] || die "$DIR is not a finished release; build it first"
[[ "$("${LIB[@]}" manifest-get "$MANIFEST" version)" == "$VERSION" ]] || die "the manifest in $DIR is not for $VERSION"
COMMIT="$(sed -n 's/^commit=//p' "$DIR/BUILD_INFO")"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "BUILD_INFO has no commit"
git -C "$ROOT" cat-file -e "$COMMIT^{commit}" 2>/dev/null || die "commit $COMMIT is not in this repository"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
LISTING="$("${LIB[@]}" check-assets "$MANIFEST")" || die "the files in $DIR do not match the manifest"
mapfile -t FILES <<<"$LISTING"
[[ "${#FILES[@]}" -gt 0 ]] || die "the manifest names no files"
SIGNED=("$MANIFEST")
[[ "$KIND" == rules ]] && SIGNED+=("$DIR/${FILES[0]}")
verify_with_embedded_key "$WORK" "${SIGNED[@]}"

REPO="${OMNIA_UPDATE_REPO:-$("${LIB[@]}" rust-const "$ROOT/backend/src/updates/releases.rs" DEFAULT_REPO)}"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "bad repository name '$REPO'"

NOTES_FILE="$DIR/github-notes.md"
ASSETS=()
if [[ "$KIND" == app ]]; then
    CHANNEL="$("${LIB[@]}" manifest-get "$MANIFEST" channel)"
    SECURITY="$("${LIB[@]}" manifest-get "$MANIFEST" security)"
    TITLE="Omnia $VERSION"
    {
        [[ "$SECURITY" == true ]] && printf '**Security release.** Update as soon as possible.\n\n'
        python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["notes"]["en"])' "$MANIFEST"
        printf '\nInstalls verify `omnia-manifest.json` with its Ed25519 signature `omnia-manifest.json.sig` before using anything.\n'
    } >"$NOTES_FILE"
    ASSETS+=("$MANIFEST" "$MANIFEST.sig")
    for file in "${FILES[@]}"; do ASSETS+=("$DIR/$file"); done
    # the offline bundles must hold exactly the files just verified
    BUNDLES="$(python3 "$TOOLS_DIR/offline_bundle.py" check "$DIR")" \
        || die "the offline bundles in $DIR are missing or do not match the release; run make_offline_bundles.sh"
    mapfile -t BUNDLE_FILES <<<"$BUNDLES"
    for file in "${BUNDLE_FILES[@]}"; do ASSETS+=("$DIR/$file"); done
    # the Windows install kit (not an update package: SHA256SUMS lists it)
    KIT="$DIR/omnia-$VERSION-windows-x86_64-install.zip"
    if [[ -f "$KIT" ]]; then ASSETS+=("$KIT"); fi
    FLAGS=()
    [[ "$CHANNEL" == beta ]] && FLAGS+=(--prerelease)
else
    TITLE="Omnia rules $VERSION"
    SOURCES="$("${LIB[@]}" manifest-get "$MANIFEST" sources | paste -sd, -)"
    printf 'Signed YARA rules bundle %s (sources: %s). Omnia installs it after verifying both signatures.\n' \
        "$VERSION" "$SOURCES" >"$NOTES_FILE"
    OFFLINE="$DIR/omnia-rules-$VERSION.tar"
    [[ -f "$OFFLINE" ]] || die "$OFFLINE (the offline import file) is missing; build the release again"
    ASSETS+=("$MANIFEST" "$MANIFEST.sig" "$DIR/${FILES[0]}" "$DIR/${FILES[0]}.sig" "$OFFLINE")
    # a rules bundle never takes the "Latest" badge from the app release
    FLAGS=(--latest=false)
fi
ASSETS+=("$DIR/SHA256SUMS")

# The public repository holds clean snapshots, not this repository's history: OMNIA_RELEASE_PUBLIC_COMMIT
# names the public commit to tag, accepted only when its file tree is exactly the built commit's tree.
TARGET="$COMMIT"
if [[ -n "${OMNIA_RELEASE_PUBLIC_COMMIT:-}" ]]; then
    [[ "$OMNIA_RELEASE_PUBLIC_COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "OMNIA_RELEASE_PUBLIC_COMMIT must be a full commit id"
    require_tools gh
    PUBLIC_TREE="$(gh api "repos/$REPO/commits/$OMNIA_RELEASE_PUBLIC_COMMIT" --jq .commit.tree.sha)" \
        || die "commit $OMNIA_RELEASE_PUBLIC_COMMIT is not in $REPO"
    # the snapshot is `git archive` of the built commit: its tree leaves out the export-ignore files
    EXPORT_INDEX="$WORK/export-index"
    GIT_INDEX_FILE="$EXPORT_INDEX" git -C "$ROOT" read-tree "$COMMIT"
    GIT_INDEX_FILE="$EXPORT_INDEX" git -C "$ROOT" ls-files -z \
        | GIT_INDEX_FILE="$EXPORT_INDEX" git -C "$ROOT" check-attr -z --stdin --cached export-ignore \
        | python3 -c 'import sys; f=sys.stdin.buffer.read().split(b"\0"); sys.stdout.buffer.write(b"".join(f[i]+b"\0" for i in range(0, len(f)-2, 3) if f[i+2]==b"set"))' \
        | GIT_INDEX_FILE="$EXPORT_INDEX" git -C "$ROOT" rm -q --cached --pathspec-from-file=- --pathspec-file-nul
    [[ "$PUBLIC_TREE" == "$(GIT_INDEX_FILE="$EXPORT_INDEX" git -C "$ROOT" write-tree)" ]] \
        || die "the public commit $OMNIA_RELEASE_PUBLIC_COMMIT does not hold the same files as the built commit $COMMIT"
    TARGET="$OMNIA_RELEASE_PUBLIC_COMMIT"
    printf 'Public commit %s holds exactly the files of the built commit %s.\n' "$TARGET" "$COMMIT"
fi

CMD=(gh release create "$TAG" --repo "$REPO" --target "$TARGET" --title "$TITLE" --notes-file "$NOTES_FILE" "${FLAGS[@]}" "${ASSETS[@]}")
printf 'Signatures verified. The command that publishes %s:\n\n' "$TAG"
printf '%q ' "${CMD[@]}"
printf '\n\n'
if [[ "$YES" -ne 1 ]]; then
    echo "Nothing was published. Check the command, then run it, or run this script again with --yes."
    exit 0
fi
require_tools gh
"${CMD[@]}"
