#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Generates a new password-protected Ed25519 release key pair into a directory (the reserve key, or a
# replacement of the release key). Nothing is published and no other file is touched.
# See docs/RELEASING.md, "The release key" and "The reserve key".
#
#   backend/tools/release_keys.sh <directory> [--name <file name without extension>]
#
# Writes, never overwriting anything:
#   <directory>/<name>.pem       private key, PKCS#8 encrypted with the password (scrypt + AES-256-CBC), mode 600
#   <directory>/<name>.pub.pem   public key (PEM)
#   <directory>/<name>.pub.b64   public key, raw 32 bytes in base64: the value for signing.rs
# Default name: omnia-release-reserve-ed25519.
#
# The password is asked twice at the terminal without echo, or read from the first two lines of
# standard input with OMNIA_RELEASE_PASS_STDIN=1 (scripts, tests). It is never a command-line
# argument and reaches openssl only through a pipe on file descriptor 3.
set -euo pipefail
umask 077

MIN_PASSWORD_LENGTH=12
NAME="omnia-release-reserve-ed25519"

die() {
    printf 'refused: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '%s\n' "$*" >&2
}

usage() {
    echo "usage: $0 <directory> [--name <file name without extension>]" >&2
    exit 2
}

DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --name) [[ $# -ge 2 ]] || usage; NAME="$2"; shift 2 ;;
        -h|--help) usage ;;
        -*) usage ;;
        *) [[ -z "$DIR" ]] || usage; DIR="$1"; shift ;;
    esac
done
[[ -n "$DIR" ]] || usage
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,64}$ && "$NAME" != .* ]] || die "the name may hold letters, digits, '.', '_' and '-' only"

command -v openssl >/dev/null 2>&1 || die "'openssl' is not installed"
major="$(openssl version | awk '{print $2}' | cut -d. -f1)"
[[ "$major" =~ ^[0-9]+$ && "$major" -ge 3 ]] || die "OpenSSL 3 or newer is needed"

# the nearest folder that exists already must not be inside a git working tree
probe="$DIR"
while [[ ! -d "$probe" ]]; do probe="$(dirname -- "$probe")"; done
if command -v git >/dev/null 2>&1 && git -C "$probe" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    die "$DIR is inside a git working tree: a private key must never be next to source code"
fi
mkdir -p -- "$DIR"
DIR="$(cd -- "$DIR" && pwd)"
PEM="$DIR/$NAME.pem"
PUB_PEM="$DIR/$NAME.pub.pem"
PUB_B64="$DIR/$NAME.pub.b64"
for file in "$PEM" "$PUB_PEM" "$PUB_B64"; do
    [[ ! -e "$file" ]] || die "$file already exists: nothing is overwritten, pick another --name or directory"
done

read_password() {
    local prompt="$1" line=""
    if [[ "${OMNIA_RELEASE_PASS_STDIN:-}" == "1" ]]; then
        IFS= read -r line || die "no password on standard input (OMNIA_RELEASE_PASS_STDIN=1)"
    else
        { : </dev/tty; } 2>/dev/null \
            || die "no terminal to ask the password on (set OMNIA_RELEASE_PASS_STDIN=1 to read it from standard input)"
        IFS= read -r -s -p "$prompt" line </dev/tty || die "the password was not entered"
        printf '\n' >&2
    fi
    printf -v "$2" '%s' "$line"
}

PASS=""
CONFIRM=""
read_password "New password of the key (at least $MIN_PASSWORD_LENGTH characters): " PASS
read_password "The same password again: " CONFIRM
[[ "$PASS" == "$CONFIRM" ]] || die "the two passwords differ"
CONFIRM=""
[[ "${#PASS}" -ge "$MIN_PASSWORD_LENGTH" ]] || die "the password needs at least $MIN_PASSWORD_LENGTH characters"

# the password on descriptor 3, through a pipe (printf is a shell builtin: no process argument)
with_pass() {
    "$@" 3< <(printf '%s\n' "$PASS")
}

FINISHED=0
cleanup() {
    if [[ "$FINISHED" -ne 1 ]]; then rm -f -- "$PEM" "$PUB_PEM" "$PUB_B64"; fi
}
trap cleanup EXIT

# the unencrypted key only travels through the pipe between the two openssl processes
openssl genpkey -algorithm ed25519 \
    | with_pass openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt -passout fd:3 -out "$PEM" \
    || die "the key could not be generated"
chmod 600 "$PEM"
grep -q -- '-----BEGIN ENCRYPTED PRIVATE KEY-----' "$PEM" || die "the key file is not encrypted"
with_pass openssl pkey -in "$PEM" -passin fd:3 -pubout -out "$PUB_PEM" 2>/dev/null || die "the public key could not be written"
with_pass openssl pkey -in "$PEM" -passin fd:3 -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A >"$PUB_B64"
chmod 644 "$PUB_PEM" "$PUB_B64"
[[ "$(openssl base64 -d -A -in "$PUB_B64" | wc -c)" -eq 32 ]] || die "the public key is not 32 bytes"

# self-check: the protected key signs, and the public key verifies the signature
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; cleanup' EXIT
printf 'omnia-release-key-check-v1' >"$WORK/message"
with_pass openssl pkeyutl -sign -rawin -inkey "$PEM" -passin fd:3 -in "$WORK/message" -out "$WORK/sig" \
    || die "the new key could not sign"
openssl pkeyutl -verify -rawin -pubin -inkey "$PUB_PEM" -in "$WORK/message" -sigfile "$WORK/sig" >/dev/null 2>&1 \
    || die "the new key's signature does not verify"
PASS=""
FINISHED=1

info "new password-protected key pair written:"
info "  private key  $PEM (mode 600, encrypted with your password)"
info "  public key   $PUB_PEM"
info "  for the program, RELEASE_RESERVE_PUBLIC_KEY_B64 in backend/src/updates/signing.rs:"
printf '%s\n' "$(cat "$PUB_B64")"
info ""
info "Next (docs/RELEASING.md): copy the folder to a USB stick kept in a safe place, keep the password"
info "apart from the stick, and never commit the private key."
