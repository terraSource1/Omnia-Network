#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Installs Omnia on macOS as a launchd daemon, from a checkout where the release binary is built:
#   cd backend && cargo build --release && sudo ./deploy/macos/install.sh
#   sudo ./deploy/macos/install.sh --uninstall    # stops and removes the daemon, keeps the data
# Files go to /Library/Application Support/Omnia laid out like the repository (bin/, frontend/,
# backend/rules/, ...). Omnia runs as the dedicated service account `_omnia` (created here with dscl,
# no login, no home): it owns data/ and logs/ and nothing else; the program and application files
# belong to root and are read-only for it. See backend/deploy/README-platforms.md.
# Not code-signed (session 20): Gatekeeper does not check binaries started by launchd from a path.
set -eu

ROOT="/Library/Application Support/Omnia"
SERVICE_USER="_omnia"
PLIST_NAME="org.omnia-network.omnia.plist"
PLIST="/Library/LaunchDaemons/$PLIST_NAME"
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root (sudo)." >&2
    exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
    launchctl bootout system "$PLIST" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Omnia daemon removed; $ROOT (data included) and the account $SERVICE_USER kept."
    exit 0
fi

BIN="$REPO/backend/target/release/omnia_backend_rust"
if [ ! -x "$BIN" ]; then
    echo "$BIN not found: run 'cargo build --release' in backend/ first." >&2
    exit 1
fi

launchctl bootout system "$PLIST" 2>/dev/null || true

# The service account: a hidden system user and group of the same free id (200-399, the range macOS
# keeps for service accounts), no shell, no home folder, no password.
if ! dscl . -read "/Users/$SERVICE_USER" UniqueID >/dev/null 2>&1; then
    used=$( (dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID) | awk '{print $2}')
    id=399
    while echo "$used" | grep -qx "$id"; do
        id=$((id - 1))
        if [ "$id" -lt 200 ]; then
            echo "No free system id between 200 and 399 for $SERVICE_USER." >&2
            exit 1
        fi
    done
    dscl . -create "/Groups/$SERVICE_USER"
    dscl . -create "/Groups/$SERVICE_USER" PrimaryGroupID "$id"
    dscl . -create "/Groups/$SERVICE_USER" RealName "Omnia-Network"
    dscl . -create "/Groups/$SERVICE_USER" Password "*"
    dscl . -create "/Users/$SERVICE_USER"
    dscl . -create "/Users/$SERVICE_USER" UniqueID "$id"
    dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$id"
    dscl . -create "/Users/$SERVICE_USER" RealName "Omnia-Network"
    dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
    dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory /var/empty
    dscl . -create "/Users/$SERVICE_USER" Password "*"
    dscl . -create "/Users/$SERVICE_USER" IsHidden 1
fi

install -d -m 755 "$ROOT" "$ROOT/bin" "$ROOT/backend" "$ROOT/backend/tools" "$ROOT/backend/deploy/config"
install -d -m 700 "$ROOT/data"
install -d -m 750 "$ROOT/logs"
install -m 755 "$BIN" "$ROOT/bin/omnia_backend_rust"
# application files the binary reads by path (replaced on every install, data untouched)
rm -rf "$ROOT/frontend" "$ROOT/backend/rules" "$ROOT/backend/deploy/config/guardrails"
cp -R "$REPO/frontend" "$ROOT/frontend"
cp -R "$REPO/backend/rules" "$ROOT/backend/rules"
cp -R "$REPO/backend/deploy/config/guardrails" "$ROOT/backend/deploy/config/guardrails"
install -m 644 "$REPO/backend/tools/omnia_server_agent.py" "$ROOT/backend/tools/omnia_server_agent.py"
chown -R root:wheel "$ROOT"
chmod -R go-w "$ROOT"
# the only places the service account may write (an upgrade from a root install hands them over)
chown -R "$SERVICE_USER:$SERVICE_USER" "$ROOT/data" "$ROOT/logs"
[ ! -f "$ROOT/.env" ] || { chown "root:$SERVICE_USER" "$ROOT/.env"; chmod 640 "$ROOT/.env"; }

install -m 644 -o root -g wheel "$HERE/$PLIST_NAME" "$PLIST"
launchctl bootstrap system "$PLIST"
echo "Omnia started as $SERVICE_USER: http://127.0.0.1:8000 (log: $ROOT/logs/gateway.log)"
echo "Setup code of a new installation: sudo cat \"$ROOT/data/setup_code.txt\""
