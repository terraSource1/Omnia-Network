#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
set -e

# ==============================================================================
# Omnia Network - the Rust server on port 8000 (no Python; ADR-005)
# ==============================================================================
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/../.." >/dev/null 2>&1 && pwd )"
cd "$DIR"
mkdir -p logs

echo "===================================================================="
echo "  OMNIA NETWORK - SERVER RUST (PORTA 8000)"
echo "===================================================================="

# 1. Release build
echo "[+] Compilazione server Rust (release)..."
cargo build --release --quiet --manifest-path backend/Cargo.toml

# 2. Free port 8000 (an old instance started directly on it)
OLD_PID=$(lsof -ti:8000 2>/dev/null || true)
if [ -n "$OLD_PID" ]; then
    echo "[+] Rilascio porta 8000 (PID: $OLD_PID)..."
    kill -15 $OLD_PID 2>/dev/null || true
    sleep 1
fi

# 3. Start: it serves the API, web/ and the background jobs (calendar, network monitor, anomalies, startup tasks)
# Address and switches come from one place: the environment or /etc/omnia/omnia.toml (docs/CONFIGURATION.md).
# Unset, Omnia listens on 127.0.0.1:8000 only.
echo "[🚀] Avvio server Rust su ${OMNIA_GATEWAY_ADDR:-127.0.0.1:8000} ..."
MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" ./backend/target/release/omnia_backend_rust
