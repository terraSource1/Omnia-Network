#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# =========================================================================
# Omnia-Network - Automated Database Backup Script
# Usage: ./backend/deploy/backup_database.sh
# Can be scheduled via crontab (e.g. 0 3 * * * to run nightly at 3:00 AM)
# =========================================================================

set -e
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BACKUP_DIR="${PROJECT_DIR}/data/backups"
DB_FILE="${PROJECT_DIR}/data/omnia_database.db"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_FILE="${BACKUP_DIR}/omnia_database_backup_${TIMESTAMP}.db"

mkdir -p "${BACKUP_DIR}"

if [ ! -f "${DB_FILE}" ]; then
    echo "❌ Errore: File database non trovato in ${DB_FILE}"
    exit 1
fi

# SQLite online backup via sqlite3 command line tool
if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DB_FILE}" ".backup '${BACKUP_FILE}'"
    echo "✅ Backup consistente creato con successo in: ${BACKUP_FILE}"
else
    # Fallback sicuro: python sqlite3 backup
    python3 -c "
import sqlite3
src = sqlite3.connect('${DB_FILE}')
dst = sqlite3.connect('${BACKUP_FILE}')
with dst:
    src.backup(dst)
dst.close()
src.close()
"
    echo "✅ Backup creato con successo via Python in: ${BACKUP_FILE}"
fi

# Mantieni solo gli ultimi 30 backup (rotazione automatica per non riempire il disco)
find "${BACKUP_DIR}" -name "omnia_database_backup_*.db" -type f -mtime +30 -delete 2>/dev/null || true
echo "📦 Rotazione backup completata (conservati ultimi 30 giorni)."
