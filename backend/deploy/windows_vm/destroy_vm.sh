#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Omnia - removes a test VM made by create_vm.sh, with its disk and setup files.
#   ./destroy_vm.sh omnia-win11
set -euo pipefail
NAME="${1:?usage: destroy_vm.sh NAME}"
DIR="${OMNIA_VM_DIR:-$HOME/omnia-vms}"
[[ "$NAME" =~ ^[A-Za-z0-9-]{1,15}$ ]] || { echo "bad VM name" >&2; exit 2; }
virsh destroy "$NAME" >/dev/null 2>&1 || true
virsh undefine "$NAME" --nvram --tpm >/dev/null 2>&1 || virsh undefine "$NAME" --nvram
[ -d "$DIR/$NAME" ] && rm -r -- "${DIR:?}/$NAME"
echo "VM $NAME removed."
