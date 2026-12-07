#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# Omnia - creates one Windows test VM in local KVM/QEMU (libvirt) from a Microsoft evaluation ISO that
# YOU downloaded (this script never downloads anything).
#
#   ./create_vm.sh --iso ~/Downloads/Win11_Eval.iso --kind win11
#   ./create_vm.sh --iso ~/Downloads/Server2022_Eval.iso --kind server2022 --name omnia-dc
#
# Kinds: win11 | win10 | server2022. Needs: virt-install, qemu-img, xorriso (or genisoimage), OVMF and,
# for win11, swtpm. The VM sits on libvirt's "default" NAT network; Omnia is reached at the host side
# address of that network (192.168.122.1 unless --omnia-server says otherwise).
# The generated admin password is written to <dir>/<name>/admin_password (mode 600), never to Git.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ISO="" KIND="" NAME="" RAM=4096 CPUS=2 DISK_GB=64
DIR="${OMNIA_VM_DIR:-$HOME/omnia-vms}"
OMNIA_SERVER="192.168.122.1"

usage() { sed -n '2,14p' "$0"; exit 2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --iso) ISO="$2"; shift 2 ;;
        --kind) KIND="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        --ram) RAM="$2"; shift 2 ;;
        --cpus) CPUS="$2"; shift 2 ;;
        --disk) DISK_GB="$2"; shift 2 ;;
        --dir) DIR="$2"; shift 2 ;;
        --omnia-server) OMNIA_SERVER="$2"; shift 2 ;;
        *) usage ;;
    esac
done
[ -f "$ISO" ] || { echo "ISO not found: $ISO" >&2; usage; }

case "$KIND" in
    win11) INDEX=1; OS_VARIANT=win11; TPM=1 ;;
    win10) INDEX=1; OS_VARIANT=win10; TPM=0 ;;
    # evaluation ISO: index 2 = Standard with Desktop Experience
    server2022) INDEX=2; OS_VARIANT=win2k22; TPM=0 ;;
    *) echo "unknown --kind: $KIND" >&2; usage ;;
esac
NAME="${NAME:-omnia-$KIND}"
[[ "$NAME" =~ ^[A-Za-z0-9-]{1,15}$ ]] || { echo "--name: letters, digits, '-' (max 15, it is the computer name)" >&2; exit 2; }
[[ "$OMNIA_SERVER" =~ ^[0-9A-Fa-f.:]+$ ]] || { echo "--omnia-server must be an IP address" >&2; exit 2; }

for tool in virt-install qemu-img; do command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }; done
MKISO="$(command -v xorriso || command -v genisoimage || true)"
[ -n "$MKISO" ] || { echo "missing: xorriso or genisoimage" >&2; exit 1; }
if [ "$TPM" = 1 ]; then command -v swtpm >/dev/null || { echo "missing: swtpm (Windows 11 needs a TPM)" >&2; exit 1; }; fi
if virsh dominfo "$NAME" >/dev/null 2>&1; then echo "a VM named $NAME already exists (destroy_vm.sh $NAME)" >&2; exit 1; fi

VM_DIR="$DIR/$NAME"
mkdir -p "$VM_DIR/cd"
chmod 700 "$VM_DIR"
PASSWORD="Om-$(head -c 18 /dev/urandom | base64 | tr '/+' 'xy')"
umask 077
printf '%s\n' "$PASSWORD" > "$VM_DIR/admin_password"

sed -e "s/@IMAGE_INDEX@/$INDEX/g" -e "s/@COMPUTER_NAME@/$NAME/g" -e "s/@OMNIA_SERVER@/$OMNIA_SERVER/g" \
    -e "s/@ADMIN_PASSWORD@/$PASSWORD/g" "$HERE/autounattend.xml" > "$VM_DIR/cd/autounattend.xml"
cp "$HERE"/*.ps1 "$VM_DIR/cd/"
if [ "$(basename "$MKISO")" = xorriso ]; then
    xorriso -as mkisofs -quiet -J -r -V OMNIA_SETUP -o "$VM_DIR/setup.iso" "$VM_DIR/cd"
else
    genisoimage -quiet -J -r -V OMNIA_SETUP -o "$VM_DIR/setup.iso" "$VM_DIR/cd"
fi
rm -f "$VM_DIR/cd/autounattend.xml"

qemu-img create -q -f qcow2 "$VM_DIR/disk.qcow2" "${DISK_GB}G"
TPM_ARGS=()
[ "$TPM" = 1 ] && TPM_ARGS=(--tpm backend.type=emulator,backend.version=2.0,model=tpm-crb)

virt-install --name "$NAME" --osinfo "$OS_VARIANT" --memory "$RAM" --vcpus "$CPUS" \
    --boot uefi --features smm.state=on "${TPM_ARGS[@]}" \
    --disk "path=$VM_DIR/disk.qcow2,bus=sata" \
    --cdrom "$ISO" --disk "path=$VM_DIR/setup.iso,device=cdrom,bus=sata" \
    --network network=default,model=e1000e --graphics spice --noautoconsole

echo "VM $NAME is installing (about 20-40 minutes; watch it with: virt-viewer $NAME)."
echo "Admin account: omnia-admin, password in $VM_DIR/admin_password"
echo "When it is done, C:\\omnia_winrm_setup.txt inside the VM holds the WinRM values to enter in Omnia."
