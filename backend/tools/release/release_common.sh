# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Shared helpers of make_release.sh, make_rules_release.sh and publish_release.sh (sourced, bash).
# The caller sets ROOT (repository root) before sourcing. Nothing here publishes anything.
# shellcheck shell=bash

TOOLS_DIR="$ROOT/backend/tools/release"
LIB=(python3 "$TOOLS_DIR/release_lib.py")
SIGNING_RS="$ROOT/backend/src/updates/signing.rs"
DEFAULT_KEY="$HOME/.config/omnia-release/omnia-release-ed25519.pem"
# SubjectPublicKeyInfo DER prefix of an Ed25519 public key (RFC 8410); the raw 32 bytes follow it.
ED25519_SPKI_PREFIX='\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'

die() {
    printf 'refused: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '%s\n' "$*" >&2
}

require_tools() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || die "'$tool' is not installed"
    done
    if [[ " $* " == *" openssl "* ]]; then
        local major
        major="$(openssl version | awk '{print $2}' | cut -d. -f1)"
        [[ "$major" =~ ^[0-9]+$ && "$major" -ge 3 ]] || die "OpenSSL 3 or newer is needed (pkeyutl -rawin for Ed25519)"
    fi
}

require_clean_tree() {
    local dirty
    dirty="$(git -C "$ROOT" status --porcelain --untracked-files=normal)"
    [[ -z "$dirty" ]] || die "the working tree is not clean; commit or stash first:
$dirty"
}

tag_must_not_exist() {
    if git -C "$ROOT" rev-parse -q --verify "refs/tags/$1" >/dev/null; then
        die "tag $1 already exists: this version was released already, pick a new one"
    fi
}

file_mode() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

# The public key the program embeds (backend/src/updates/signing.rs), raw 32 bytes in base64.
embedded_public_key() {
    "${LIB[@]}" rust-const "$SIGNING_RS" RELEASE_PUBLIC_KEY_B64
}

# The reserve public key of signing.rs, empty while its slot is empty (installs accept either key).
embedded_reserve_key() {
    "${LIB[@]}" rust-const --optional "$SIGNING_RS" RELEASE_RESERVE_PUBLIC_KEY_B64
}

# ---- password-protected release key -----------------------------------------------------------
# A protected key (PKCS#8 "ENCRYPTED PRIVATE KEY", see backend/tools/release_keys.sh) is opened with
# its password, asked once at the terminal without echo, or read from the first line of standard
# input when OMNIA_RELEASE_PASS_STDIN=1 (scripts, tests). The password is kept in a shell variable
# that is not exported and reaches openssl only through a pipe on file descriptor 3
# (`-passin fd:3`): never a command-line argument, an environment variable or a file.
RELEASE_KEY_PASS=""

release_key_is_protected() {
    grep -q -- '-----BEGIN ENCRYPTED PRIVATE KEY-----' "$1"
}

# openssl_with_key ARGS...: openssl with the release key's password (if any) on descriptor 3
openssl_with_key() {
    openssl "$@" -passin fd:3 3< <(printf '%s\n' "$RELEASE_KEY_PASS")
}

# read_password PROMPT VAR: one line, from the terminal without echo (or stdin, see above)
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

# unlock_release_key KEY: asks the password of a protected key and checks that it opens the key
unlock_release_key() {
    local key="$1"
    RELEASE_KEY_PASS=""
    if ! release_key_is_protected "$key"; then
        info "warning: $key is not password-protected; protect it (docs/RELEASING.md, \"The release key\")"
        return 0
    fi
    read_password "Password of the release key $key: " RELEASE_KEY_PASS
    openssl_with_key pkey -in "$key" -noout 2>/dev/null || die "wrong password for $key"
}

# Writes a PEM public key from a raw base64 Ed25519 key: public_pem_from_b64 B64 OUT_PEM
public_pem_from_b64() {
    local der="$2.der"
    {
        # shellcheck disable=SC2059  # the prefix is a fixed byte string of \x escapes
        printf "$ED25519_SPKI_PREFIX"
        printf '%s' "$1" | openssl base64 -d -A
    } >"$der"
    [[ "$(wc -c <"$der")" -eq 44 ]] || die "the embedded public key is not 32 bytes"
    openssl pkey -pubin -inform DER -in "$der" -out "$2" 2>/dev/null || die "cannot read the embedded public key"
    rm -f "$der"
}

# Checks the private key file (asking its password when it is protected) and that it belongs to the
# release key or the reserve key of signing.rs.
check_release_key() {
    local key="$1" mode public reserve
    [[ -f "$key" ]] || die "release key not found: $key (set OMNIA_RELEASE_KEY or see docs/RELEASING.md)"
    mode="$(file_mode "$key")"
    [[ "$mode" =~ ^[0-7]+$ ]] || die "cannot read the permissions of $key"
    if (( (8#$mode & 8#077) != 0 )); then
        die "release key $key is readable by group or others (mode $mode); run: chmod 600 '$key'"
    fi
    unlock_release_key "$key"
    openssl_with_key pkey -in "$key" -noout -text 2>/dev/null | head -n1 | grep -q 'ED25519 Private-Key' \
        || die "$key is not an Ed25519 private key"
    public="$(openssl_with_key pkey -in "$key" -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A)"
    reserve="$(embedded_reserve_key)"
    if [[ "$public" == "$(embedded_public_key)" ]]; then
        return 0
    elif [[ -n "$reserve" && "$public" == "$reserve" ]]; then
        info "signing with the RESERVE release key (RELEASE_RESERVE_PUBLIC_KEY_B64)"
        return 0
    fi
    die "$key does not match RELEASE_PUBLIC_KEY_B64 or RELEASE_RESERVE_PUBLIC_KEY_B64 in backend/src/updates/signing.rs: installs would refuse this release"
}

# sign_file KEY FILE -> FILE.sig (base64 of the raw 64-byte Ed25519 signature, no newline)
sign_file() {
    local key="$1" file="$2" raw
    raw="$(mktemp)"
    openssl_with_key pkeyutl -sign -rawin -inkey "$key" -in "$file" -out "$raw" || { rm -f "$raw"; die "signing $file failed"; }
    openssl base64 -A -in "$raw" | tr -d '\n' >"$file.sig"
    rm -f "$raw"
}

# verify_file FILE PUBLIC_PEM...: FILE.sig must verify with one of the keys (the check the installs run)
verify_file() {
    local file="$1" raw pem
    shift
    raw="$(mktemp)"
    openssl base64 -d -A -in "$file.sig" -out "$raw" 2>/dev/null || { rm -f "$raw"; die "$file.sig is not base64"; }
    for pem in "$@"; do
        if openssl pkeyutl -verify -rawin -pubin -inkey "$pem" -in "$file" -sigfile "$raw" >/dev/null 2>&1; then
            rm -f "$raw"
            return 0
        fi
    done
    rm -f "$raw"
    die "the signature of $(basename "$file") does not verify with the keys in signing.rs"
}

# verify_with_embedded_key WORKDIR FILE...: self-check of every signature with signing.rs's keys
# (the release key, and the reserve key when its slot is filled)
verify_with_embedded_key() {
    local work="$1" reserve file
    local pems=("$work/release-public.pem")
    shift
    public_pem_from_b64 "$(embedded_public_key)" "${pems[0]}"
    reserve="$(embedded_reserve_key)"
    if [[ -n "$reserve" ]]; then
        pems+=("$work/release-reserve-public.pem")
        public_pem_from_b64 "$reserve" "${pems[1]}"
    fi
    for file in "$@"; do
        verify_file "$file" "${pems[@]}"
    done
}

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}
