#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Omnia-Network dev server: the Rust binary in debug mode, rebuilt and restarted on every saved change.
# While a build runs the previous server keeps answering; a failed build leaves it running.
# On :8000 the systemd service (same port, same database) is stopped and started again on exit;
# Caddy keeps serving https:// in front of whichever of the two is running.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"
BACKEND="$PROJECT_ROOT/backend"
BINARY="$BACKEND/target/debug/omnia_backend_rust"
STAMP="$BACKEND/target/.run_dev_stamp"
WATCHED=("$BACKEND/src" "$BACKEND/Cargo.toml" "$BACKEND/Cargo.lock")
SERVICE=omnia-gateway.service
POLL_SECONDS=1

export OMNIA_GATEWAY_ADDR="${OMNIA_GATEWAY_ADDR:-127.0.0.1:8000}"
# fewer glibc malloc arenas: lower peak RSS (session 9 measurement)
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
# the debug binary and the files being edited are not the accepted ones: no integrity job here
export OMNIA_INTEGRITY="${OMNIA_INTEGRITY:-off}"
cd "$PROJECT_ROOT"

server_pid=""
service_was_active=false

stop_server() {
    [ -n "$server_pid" ] || return 0
    kill "$server_pid" 2>/dev/null
    wait "$server_pid" 2>/dev/null
    server_pid=""
}

cleanup() {
    stop_server
    if $service_was_active; then
        echo "Riavvio del servizio $SERVICE..."
        systemctl --user start "$SERVICE"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [[ "$OMNIA_GATEWAY_ADDR" == *:8000 ]] && systemctl --user is-active --quiet "$SERVICE" 2>/dev/null; then
    echo "Il servizio $SERVICE usa la porta 8000: lo fermo finché questo script è in esecuzione."
    systemctl --user stop "$SERVICE"
    service_was_active=true
fi

echo "Omnia-Network dev server (Rust, debug) su http://$OMNIA_GATEWAY_ADDR"
echo "Root: $PROJECT_ROOT"
echo "Ricompila e riavvia a ogni modifica in backend/src, Cargo.toml, Cargo.lock. Ctrl+C per uscire."

mkdir -p "$(dirname "$STAMP")"
while true; do
    # Stamp before building, so a file saved during the build triggers another one
    touch "$STAMP"
    echo "== Compilazione..."
    if cargo build --manifest-path "$BACKEND/Cargo.toml"; then
        stop_server
        "$BINARY" &
        server_pid=$!
        echo "== Server avviato (pid $server_pid)"
    else
        echo "== Compilazione fallita: ${server_pid:+resta attivo il server precedente; }correggi e salva."
    fi
    until [ -n "$(find "${WATCHED[@]}" -newer "$STAMP" -print -quit 2>/dev/null)" ]; do
        sleep "$POLL_SECONDS"
    done
done
