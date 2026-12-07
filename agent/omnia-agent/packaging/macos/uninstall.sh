#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Removes the Omnia agent from a Mac: daemon, program, data folder (token, configuration, queue)
# and log. Run as root:  sudo /usr/local/share/omnia-agent/uninstall.sh
# Then revoke and delete the agent in Omnia > Endpoint (its token stops working at once).
set -u

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo." >&2
    exit 1
fi

PLIST=/Library/LaunchDaemons/org.omnia-network.agent.plist
launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
rm -f "$PLIST" /usr/local/bin/omnia-agent /Library/Logs/omnia-agent.log
rm -rf "/Library/Application Support/Omnia Agent" /usr/local/share/omnia-agent
pkgutil --forget org.omnia-network.agent >/dev/null 2>&1 || true
echo "Omnia agent removed. Revoke it in Omnia > Endpoint."
