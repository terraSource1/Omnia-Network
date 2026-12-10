#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
#
# Puts the Omnia agent packages where the Omnia server serves them for the one-command install
# ("Connect a PC or server", docs/AGENT_INSTALL.md):
#
#   <project root>/agent_dist/linux-x86_64/omnia-agent
#   <project root>/agent_dist/windows-x86_64/omnia-agent.exe
#
# Usage (from anywhere in the repository):
#   backend/deploy/agent_dist.sh --build              build both (cargo; Linux: static musl binary, needs
#                                                     the x86_64-unknown-linux-musl target; Windows needs the
#                                                     x86_64-pc-windows-gnu target and mingw-w64) and copy
#   backend/deploy/agent_dist.sh [--root DIR]         copy the binaries already built
#   backend/deploy/agent_dist.sh --linux FILE --windows FILE   copy binaries built elsewhere
#
# The Linux package is built static (x86_64-unknown-linux-musl): one binary that starts on every
# x86_64 distribution (glibc of any age, musl/Alpine). Its C parts (ring) are compiled with musl-gcc
# when installed, else with gcc (CC_x86_64_unknown_linux_musl overrides both). A --linux FILE that
# is dynamically linked is copied with a warning: it starts only where its C library matches.
#   backend/deploy/agent_dist.sh --ca FILE            place the root certificate of the private CA
#                                                     behind Omnia's HTTPS proxy (agent_dist/ca.pem)
#   backend/deploy/agent_dist.sh --ca-from-caddy [URL]   the same, read from Caddy's local admin API
#                                                     (tls internal; default http://127.0.0.1:2019)
#
# --ca / --ca-from-caddy alone place only the CA (add --build, --linux or --windows for packages).
# The CA must be ONE PEM certificate, a CA (basicConstraints CA:TRUE), self-signed (a root) and
# not expired; it is written as openssl prints it and its fingerprint (SHA-256 of ca.pem, the value
# the "Connect a PC or server" commands check) is printed. Needs openssl.
#
# --root DIR: the project root of the Omnia install (default: this repository; the server reads
# OMNIA_PROJECT_ROOT). Missing binaries are skipped with a message: the page then says that
# package is not available. The server needs no restart; it hashes each file again when it changes.
#
# Agent updates from Omnia (session 20b-conn C): add --sign to every package run, e.g.
#   backend/deploy/agent_dist.sh --build --sign
#   backend/deploy/agent_dist.sh --linux FILE --windows FILE --sign [--version 0.3.0]
# Next to each package it writes the manifest `version` (platform, version, SHA-256) and signs the
# package and the manifest (`<file>.sig`, `version.sig`) with Omnia's endpoint signing key through
# `omnia_backend_rust sign` (the key never leaves data/keys/ and is never printed). Omnia offers a
# package as an agent update only when all of these match. --version defaults to the version in
# agent/omnia-agent/Cargo.toml; --signer BIN picks the backend binary (default: the release build
# of this repository, else omnia_backend_rust on PATH). Run it as the user the Omnia service runs as
# (e.g. sudo -u omnia ...), with OMNIA_PROJECT_ROOT or --root pointing at the install.
# Without --sign the old manifest and signatures are removed: agents are not offered that package.
#
# Release signature of the binary (threat T-014): the maintainer signs each agent binary offline
# with the Omnia release key (`omnia_backend_rust sign --agent FILE --version V --platform P`,
# docs/RELEASING.md), which writes FILE.release-sig. The signature covers the version and the
# platform, so it needs --sign with the same --version. Give it right after the binary it belongs to:
#   backend/deploy/agent_dist.sh --linux FILE --release-sig FILE.release-sig \
#                                --windows FILE.exe --release-sig FILE.exe.release-sig --sign --version V
# It is placed as agent_dist/<platform>/<file>.release-sig; Omnia checks it with the release keys
# built into the program, shows it on Endpoint > Agent updates and passes it to the agents, which
# check it again. A package placed without one loses its old one: agents install it only with a
# "not release-signed" warning, and not at all once they require release signatures.
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
ROOT="${OMNIA_PROJECT_ROOT:-$REPO}"
AGENT="$REPO/agent/omnia-agent"
BUILD=0
PACKAGES=''
CA_SRC=''
CADDY_URL=''
LINUX_TARGET=x86_64-unknown-linux-musl
LINUX_BIN="$AGENT/target/$LINUX_TARGET/release/omnia-agent"
WINDOWS_BIN="$AGENT/target/x86_64-pc-windows-gnu/release/omnia-agent.exe"
SIGN=0
SIGNER=''
VERSION=''
LAST_PLATFORM=''
LINUX_RELEASE_SIG=''
WINDOWS_RELEASE_SIG=''

while [ $# -gt 0 ]; do
    case "$1" in
        --build) BUILD=1; PACKAGES=1; shift ;;
        --root) ROOT="$2"; shift 2 ;;
        --linux) LINUX_BIN="$2"; PACKAGES=1; LAST_PLATFORM=linux; shift 2 ;;
        --windows) WINDOWS_BIN="$2"; PACKAGES=1; LAST_PLATFORM=windows; shift 2 ;;
        --release-sig)
            [ $# -ge 2 ] || { echo "--release-sig needs a file" >&2; exit 2; }
            case "$LAST_PLATFORM" in
                linux) LINUX_RELEASE_SIG="$2" ;;
                windows) WINDOWS_RELEASE_SIG="$2" ;;
                *) echo "--release-sig goes right after the --linux FILE or --windows FILE it signs" >&2; exit 2 ;;
            esac
            LAST_PLATFORM=''
            shift 2 ;;
        --ca) [ $# -ge 2 ] || { echo "--ca needs a file" >&2; exit 2; }; CA_SRC="$2"; shift 2 ;;
        --ca-from-caddy)
            CADDY_URL='http://127.0.0.1:2019'
            if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then CADDY_URL="$2"; shift; fi
            shift ;;
        --sign) SIGN=1; shift ;;
        --signer) [ $# -ge 2 ] || { echo "--signer needs a file" >&2; exit 2; }; SIGNER="$2"; shift 2 ;;
        --version) [ $# -ge 2 ] || { echo "--version needs a value" >&2; exit 2; }; VERSION="$2"; shift 2 ;;
        -h|--help) sed -n '5,57p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

die() { echo "agent_dist: $*" >&2; exit 1; }

# One PEM certificate, a self-signed CA, not expired: written to agent_dist/ca.pem (copy, then rename).
place_ca() {
    src="$1"
    command -v openssl >/dev/null 2>&1 || die "openssl not found: the CA cannot be checked"
    [ -f "$src" ] || die "CA file $src not found"
    [ "$(grep -c -- '-----BEGIN CERTIFICATE-----' "$src")" = 1 ] || die "$src must hold exactly one PEM certificate (the CA root)"
    openssl x509 -in "$src" -noout 2>/dev/null || die "$src is not a PEM certificate"
    openssl x509 -in "$src" -noout -text 2>/dev/null | grep -q 'CA:TRUE' || die "$src is not a CA certificate (basicConstraints CA:TRUE): give the ROOT, not the server certificate"
    openssl verify -CAfile "$src" "$src" >/dev/null 2>&1 || die "$src is not a self-signed root (for Caddy: pki/authorities/local/root.crt, not intermediate.crt)"
    openssl x509 -in "$src" -noout -checkend 0 >/dev/null 2>&1 || die "$src has expired"
    mkdir -p "$ROOT/agent_dist"
    openssl x509 -in "$src" -out "$ROOT/agent_dist/ca.pem.tmp" || die "$src could not be written"
    chmod 0644 "$ROOT/agent_dist/ca.pem.tmp"
    mv -f "$ROOT/agent_dist/ca.pem.tmp" "$ROOT/agent_dist/ca.pem"
    echo "CA root: $ROOT/agent_dist/ca.pem ($(openssl x509 -in "$ROOT/agent_dist/ca.pem" -noout -subject))"
    sha256sum "$ROOT/agent_dist/ca.pem" | cut -d' ' -f1 | sed 's/^/  sha256 /'
}

# Caddy's admin API answers GET /pki/ca/local with JSON holding root_certificate (PEM). Loopback
# only: the root goes into every device's trust, it must come from this machine's Caddy.
ca_from_caddy() {
    url="${1%/}"
    printf '%s\n' "$url" | grep -Eq '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$' \
        || die "--ca-from-caddy takes Caddy's local admin address only (http://127.0.0.1:2019, http://localhost:PORT or http://[::1]:PORT), not $url"
    command -v curl >/dev/null 2>&1 || die "curl not found"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsS --noproxy '*' --max-time 10 -o "$tmp/ca.json" "$url/pki/ca/local" || die "Caddy's admin API did not answer at $url/pki/ca/local"
    tr -d '\r\n' < "$tmp/ca.json" | sed -n 's/.*"root_certificate"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed 's/\\n/\n/g' > "$tmp/root.crt"
    [ -s "$tmp/root.crt" ] || die "no root_certificate in Caddy's answer"
    place_ca "$tmp/root.crt"
}

if [ -z "$PACKAGES" ] && [ -z "$CA_SRC$CADDY_URL" ]; then
    PACKAGES=1
fi
[ -n "$CA_SRC" ] && place_ca "$CA_SRC"
[ -n "$CADDY_URL" ] && ca_from_caddy "$CADDY_URL"
[ -n "$PACKAGES" ] || exit 0

if [ "$BUILD" = 1 ]; then
    rustup target list --installed 2>/dev/null | grep -q "^$LINUX_TARGET\$" \
        || die "the static Linux build needs the musl target: run 'rustup target add $LINUX_TARGET'"
    if [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
        if command -v musl-gcc >/dev/null 2>&1; then
            CC_x86_64_unknown_linux_musl=musl-gcc
        else
            CC_x86_64_unknown_linux_musl=gcc
        fi
    fi
    export CC_x86_64_unknown_linux_musl
    (cd "$AGENT" && cargo build --release --target "$LINUX_TARGET")
    if rustup target list --installed 2>/dev/null | grep -q '^x86_64-pc-windows-gnu$' && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        (cd "$AGENT" && cargo build --release --target x86_64-pc-windows-gnu)
    else
        echo "Windows build skipped: run 'rustup target add x86_64-pc-windows-gnu' and install mingw-w64 (x86_64-w64-mingw32-gcc)" >&2
    fi
fi

if [ "$SIGN" = 1 ]; then
    if [ -z "$VERSION" ]; then
        VERSION=$(sed -n 's/^version *= *"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"$/\1/p' "$AGENT/Cargo.toml" | head -n 1)
    fi
    printf '%s\n' "$VERSION" | grep -Eq '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$' || die "--version must be major.minor.patch (got '$VERSION')"
    if [ -z "$SIGNER" ]; then
        if [ -x "$REPO/backend/target/release/omnia_backend_rust" ]; then
            SIGNER="$REPO/backend/target/release/omnia_backend_rust"
        else
            SIGNER=$(command -v omnia_backend_rust 2>/dev/null) || die "omnia_backend_rust not found: build the backend or pass --signer BIN"
        fi
    fi
    [ -x "$SIGNER" ] || die "$SIGNER is not executable"
fi

# `omnia_backend_rust sign FILE` writes FILE.sig with the endpoint key of the Omnia install at $ROOT
sign_file() {
    OMNIA_PROJECT_ROOT="$ROOT" "$SIGNER" sign "$1" >/dev/null || die "$1 not signed (run as the Omnia service user, with --root at the install)"
}

# One line of base64, the length of an Ed25519 signature (88 characters); Omnia checks the signature itself.
check_release_sig() {
    [ -f "$1" ] || die "release signature $1 not found"
    [ "$(wc -l < "$1")" -le 1 ] && tr -d '\n' < "$1" | grep -Eq '^[A-Za-z0-9+/]{86}==$' \
        || die "$1 is not a release signature (one base64 line, as 'omnia_backend_rust sign --agent' writes it)"
}

put() {
    platform="$1"; source="$2"; name="$3"; release_sig="$4"
    if [ ! -f "$source" ]; then
        echo "skipped $platform: $source not found"
        [ -z "$release_sig" ] || die "--release-sig $release_sig given for $platform, but $source was not found"
        return 0
    fi
    if [ "$platform" = linux-x86_64 ] && command -v file >/dev/null 2>&1 && file -L "$source" | grep -q 'dynamically linked'; then
        echo "warning: $source is dynamically linked: it starts only on systems with its C library (build it with --build for a static binary)" >&2
    fi
    dir="$ROOT/agent_dist/$platform"
    mkdir -p "$dir"
    # copy then rename: a download running meanwhile never sees half a file
    cp "$source" "$dir/$name.tmp"
    chmod 0644 "$dir/$name.tmp"
    sha=$(sha256sum "$dir/$name.tmp" | cut -d' ' -f1)
    if [ "$SIGN" = 1 ]; then
        printf 'omnia-agent-release v1\nplatform: %s\nversion: %s\nsha256: %s\n' "$platform" "$VERSION" "$sha" > "$dir/version.tmp"
        chmod 0644 "$dir/version.tmp"
        sign_file "$dir/$name.tmp"
        sign_file "$dir/version.tmp"
        mv -f "$dir/$name.tmp.sig" "$dir/$name.sig"
        mv -f "$dir/$name.tmp" "$dir/$name"
        mv -f "$dir/version.tmp.sig" "$dir/version.sig"
        mv -f "$dir/version.tmp" "$dir/version"
    else
        rm -f "$dir/version" "$dir/version.sig" "$dir/$name.sig"
        mv -f "$dir/$name.tmp" "$dir/$name"
    fi
    if [ -n "$release_sig" ]; then
        cp "$release_sig" "$dir/$name.release-sig.tmp"
        chmod 0644 "$dir/$name.release-sig.tmp"
        mv -f "$dir/$name.release-sig.tmp" "$dir/$name.release-sig"
    else
        rm -f "$dir/$name.release-sig"
    fi
    echo "$platform: $dir/$name"
    echo "  sha256 $sha"
    if [ "$SIGN" = 1 ]; then
        echo "  version $VERSION, signed: offered to the agents as an update (Endpoint > Agent updates)"
    else
        echo "  not signed: served for new installs only, never offered as an agent update (add --sign)"
    fi
    if [ -n "$release_sig" ]; then
        echo "  release signature placed for version $VERSION (checked by Omnia with the release key: Endpoint > Agent updates)"
    else
        echo "  no release signature: agents install it with a \"not release-signed\" warning (add --release-sig)"
    fi
}

# every release signature is checked before any package is placed
for sig in "$LINUX_RELEASE_SIG" "$WINDOWS_RELEASE_SIG"; do
    [ -z "$sig" ] || check_release_sig "$sig"
done
# a release signature covers the version of the signed manifest: without --sign it can never verify
if [ -n "$LINUX_RELEASE_SIG$WINDOWS_RELEASE_SIG" ] && [ "$SIGN" != 1 ]; then
    die "--release-sig needs --sign (and the --version the binary was signed for with 'sign --agent --version')"
fi
put linux-x86_64 "$LINUX_BIN" omnia-agent "$LINUX_RELEASE_SIG"
put windows-x86_64 "$WINDOWS_BIN" omnia-agent.exe "$WINDOWS_RELEASE_SIG"
