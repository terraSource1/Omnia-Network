#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Installs Omnia on macOS as a launchd daemon, from a checkout where the release binary is built:
#   cd backend && cargo build --release && sudo ./deploy/macos/install.sh
#   sudo ./deploy/macos/install.sh --uninstall    # stops and removes the daemon, keeps the data
# Files go to /Library/Application Support/Omnia laid out like the repository (bin/, frontend/,
# backend/rules/, ...); data/ and logs/ are created there, readable by root only.
# Not code-signed (session 20): Gatekeeper does not check binaries started by launchd from a path.
set -eu

ROOT="/Library/Application Support/Omnia"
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
    echo "Omnia daemon removed; $ROOT (data included) kept."
    exit 0
fi

BIN="$REPO/backend/target/release/omnia_backend_rust"
if [ ! -x "$BIN" ]; then
    echo "$BIN not found: run 'cargo build --release' in backend/ first." >&2
    exit 1
fi

launchctl bootout system "$PLIST" 2>/dev/null || true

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

install -m 644 -o root -g wheel "$HERE/$PLIST_NAME" "$PLIST"
launchctl bootstrap system "$PLIST"
echo "Omnia started: http://127.0.0.1:8000 (log: $ROOT/logs/gateway.log)"
