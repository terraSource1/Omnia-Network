#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# ==============================================================================
# Omnia Network - Always-On System Power Configuration
# Ensures the Linux PC NEVER sleeps, hibernates, or drops Wi-Fi when unattended.
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
   echo "[ERROR] This script must be run as root: sudo bash backend/deploy/setup_always_on.sh"
   exit 1
fi

echo "======================================================"
echo "⚡ Omnia Network: Configuring Permanent ALWAYS-ON Mode"
echo "======================================================"

# 1. Mask all sleep/suspend/hibernate systemd targets
echo "--> [1/4] Masking systemd sleep targets..."
systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1 || true

# 2. Configure systemd-logind to ignore lid switch and idle triggers
echo "--> [2/4] Configuring systemd-logind (ignoring lid close & idle action)..."
mkdir -p /etc/systemd/logind.conf.d
cat << 'EOF' > /etc/systemd/logind.conf.d/99-never-sleep.conf
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleHibernateKey=ignore
IdleAction=ignore
EOF

# 3. Disable Wi-Fi Power Saving (Prevents connection drops & offline AnyDesk when idle)
echo "--> [3/4] Disabling Wi-Fi Power Saving (wifi.powersave = 2)..."
mkdir -p /etc/NetworkManager/conf.d
cat << 'EOF' > /etc/NetworkManager/conf.d/default-wifi-powersave-on.conf
[connection]
wifi.powersave = 2
EOF

cat << 'EOF' > /etc/NetworkManager/conf.d/99-disable-powersave.conf
[connection]
wifi.powersave = 2
EOF

# 4. Restart/Reload Services
echo "--> [4/4] Applying changes to systemd-logind and NetworkManager..."
systemctl restart systemd-logind || true
systemctl reload-or-restart NetworkManager || true

echo ""
echo "======================================================"
echo "✅ ALWAYS-ON MODE ACTIVATED SUCCESSFULLY!"
echo " - Sleep / Suspend / Hibernate: PERMANENTLY DISABLED"
echo " - Lid Close Action: IGNORED (PC stays 100% active)"
echo " - Wi-Fi Power Save: DISABLED (No remote dropouts)"
echo "======================================================"
