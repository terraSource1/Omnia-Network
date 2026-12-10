#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Omnia update guard (session 19): `ExecStartPre=` of the systemd unit, run before every start.
#
# After an Admin-approved install Omnia writes `data/updates/state` (plain key=value lines) with
# `state=installed` and restarts. The new version marks itself `healthy` once it has been up for a
# minute. Until then every start passes through here and counts one attempt; past 3 attempts the
# previous version is put back (every payload path from `data/updates/previous/<from>/`, the
# database from the pre-update backup) and the state becomes `rolled_back`, which the old version
# reports to the Admin.
#
# POSIX sh and coreutils only. Runs from the project root (`OMNIA_PROJECT_ROOT` when set, else the
# working directory). It always exits 0: a failing guard must never keep Omnia from starting.

MAX_ATTEMPTS=3
# Same list as `manifest::PAYLOAD_PATHS` (Linux binary name).
PAYLOAD_PATHS="omnia_backend_rust frontend backend/rules backend/tools/omnia_server_agent.py backend/deploy/config/guardrails"

cd "${OMNIA_PROJECT_ROOT:-.}" 2>/dev/null || exit 0

UPDATES=data/updates
STATE="$UPDATES/state"
[ -f "$STATE" ] || exit 0

# Everything this script writes (the state file) stays private to its owner.
umask 077

log() {
    echo "omnia-update-guard: $*" >&2
}

# The state file decides which payload is put back over the live program, so it counts only when
# nobody but root or the service user (the user this script runs as) could have written it:
# the file and its folder must belong to one of them and must not be group- or world-writable.
# Anything else is refused and left untouched for the Admin to look at.
trusted() {
    # shellcheck disable=SC2046
    set -- $(ls -ldn "$1" 2>/dev/null) || return 1
    mode=$1
    owner=$3
    case "$owner" in
        0 | "$(id -u)") ;;
        *) return 1 ;;
    esac
    case "$mode" in
        ?????w* | ????????w*) return 1 ;;
    esac
    return 0
}

if ! trusted "$STATE" || ! trusted "$UPDATES"; then
    log "refusing $STATE: it and $UPDATES must belong to root or to user $(id -un) and must not be writable by group or others (chmod go-w), nothing restored"
    exit 0
fi

# The value of one key (first line wins); empty when missing.
get() {
    sed -n "s/^$1=//p" "$STATE" | head -n 1
}

state=$(get state)
[ "$state" = installed ] || exit 0

from=$(get from)
to=$(get to)
attempts=$(get attempts)
backup=$(get backup)
db=$(get db)
started_at=$(get started_at)

# Versions are short plain words (`1.2.0`, `1.3.0-beta.1`): anything else is not trusted as a path.
valid_version() {
    case "$1" in
        '' | *[!0-9A-Za-z.-]* | .* | *..*) return 1 ;;
    esac
    return 0
}

case "$attempts" in
    '' | *[!0-9]*) attempts=0 ;;
esac
attempts=$((attempts + 1))

# Rewrites the state file atomically (temporary file + rename).
write_state() {
    {
        echo "state=$1"
        echo "from=$from"
        echo "to=$to"
        echo "attempts=$attempts"
        echo "backup=$backup"
        echo "previous=$UPDATES/previous/$from"
        echo "db=$db"
        echo "started_at=$started_at"
    } > "$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"
}

if [ "$attempts" -le "$MAX_ATTEMPTS" ]; then
    write_state installed
    log "start $attempts of $MAX_ATTEMPTS of version $to"
    exit 0
fi

if ! valid_version "$from" || ! valid_version "$to"; then
    log "state file not usable, rollback skipped"
    write_state rolled_back
    exit 0
fi

log "version $to did not come up healthy, restoring $from"
previous="$UPDATES/previous/$from"
aside="$UPDATES/failed/$to"
for path in $PAYLOAD_PATHS; do
    if [ -e "$previous/$path" ]; then
        if [ -e "$path" ] || [ -L "$path" ]; then
            mkdir -p "$aside/$(dirname "$path")"
            rm -rf "$aside/$path"
            mv -f "$path" "$aside/$path" || log "could not move aside $path"
        fi
        mkdir -p "$(dirname "$path")"
        mv -f "$previous/$path" "$path" || log "could not restore $path"
    fi
done

# The database from the pre-update backup (a `pre_update_*.db` file, never a path with `..`).
case "$backup" in
    *..*) backup_ok=no ;;
    *pre_update_*.db) backup_ok=yes ;;
    *) backup_ok=no ;;
esac
case "$db" in
    '' | *..*) backup_ok=no ;;
esac
if [ "$backup_ok" = yes ] && [ -f "$backup" ]; then
    if cp "$backup" "$db.restore-tmp"; then
        rm -f "$db-wal" "$db-shm"
        mv -f "$db.restore-tmp" "$db" || log "could not restore the database"
    else
        rm -f "$db.restore-tmp"
        log "could not copy the database backup"
    fi
else
    log "database backup missing, database left as it is"
fi

write_state rolled_back
exit 0
