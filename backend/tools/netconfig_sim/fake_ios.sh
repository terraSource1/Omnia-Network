#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
#
# The "device" behind the netconfig simulator: run by the simulator's sshd as its ForceCommand.
# It behaves like a small Cisco IOS switch for a read-only user:
#   - a single command (ssh host 'show running-config'): answers it and exits;
#   - an interactive session: shows the SIM-SW01# prompt and reads commands line by line.
# Read commands (show running-config, show version, terminal length/width) are answered; any
# configuration command is refused, so the simulator never "changes". Every command received is
# appended to $NETCONFIG_SIM_STATE/commands.log: proof of what Omnia actually sent.
# The configuration shown is fixtures/running-config-v<N>.txt, N read from $NETCONFIG_SIM_STATE/version.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${NETCONFIG_SIM_STATE:?NETCONFIG_SIM_STATE not set}"
HOSTNAME_PROMPT="SIM-SW01"

current_config() {
    local version
    version="$(tr -cd '0-9' < "$STATE/version" 2>/dev/null)"
    case "$version" in
        1|2) ;;
        *) version=1 ;;
    esac
    cat "$HERE/fixtures/running-config-v$version.txt"
}

log_command() {
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >> "$STATE/commands.log"
}

show_running_config() {
    local config bytes
    config="$(current_config)"
    bytes="$(printf '%s\n' "$config" | wc -c | tr -d ' ')"
    printf 'Building configuration...\n\nCurrent configuration : %s bytes\n' "$bytes"
    printf '%s\n' "$config"
}

show_version() {
    cat <<'EOF'
Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)
Omnia netconfig simulator - not a real device
SIM-SW01 uptime is 12 weeks, 3 days, 4 hours, 2 minutes
System image file is "flash:/c2960-lanbasek9-mz.152-7.E8.bin"
Model number                    : WS-C2960-8TC-L
System serial number            : SIM0000TEST
EOF
}

# answers one command line; returns 1 when the session should end
answer() {
    local raw="$1" cmd
    # collapse spaces and lower the case: IOS accepts "SHOW   run"
    cmd="$(printf '%s' "$raw" | tr -s ' \t' ' ' | sed 's/^ //; s/ $//' | tr '[:upper:]' '[:lower:]')"
    [ -n "$cmd" ] && log_command "$raw"
    case "$cmd" in
        "") ;;
        "terminal length "*|"terminal width "*|"terminal no monitor"|"terminal monitor") ;;
        "show running-config"|"show running-config view full"|"show run"|"sh run"|"show running"|"show startup-config"|"show start")
            show_running_config ;;
        "show version"|"sh ver"|"show ver")
            show_version ;;
        "enable") ;;
        "exit"|"quit"|"logout"|"end")
            return 1 ;;
        "conf"*|"configure"*|"write"*|"copy"*|"reload"*|"delete"*|"erase"*|"no "*|"clear"*|"debug"*)
            printf '%% Read-only simulator: "%s" refused (Omnia should never send it)\n' "$raw" ;;
        *)
            printf "%% Invalid input detected at '^' marker.\n" ;;
    esac
    return 0
}

if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
    # one or more commands separated by ';' or new lines, as some tools send them
    printf '%s\n' "$SSH_ORIGINAL_COMMAND" | tr ';' '\n' | while IFS= read -r line; do
        answer "$line" || break
    done
    exit 0
fi

printf '\n%s#' "$HOSTNAME_PROMPT"
while IFS= read -r line; do
    line="${line%$'\r'}"
    answer "$line" || break
    printf '%s#' "$HOSTNAME_PROMPT"
done
printf '\n'
exit 0
