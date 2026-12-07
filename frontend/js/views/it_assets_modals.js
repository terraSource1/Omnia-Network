// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Entry point of the "New hardware" window
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// "New hardware" from the area toolbar, the spotlight and the IP context menu: the one "New hardware"
// window (hardware_triage_modal.js), with the IP, MAC and name the caller knows, else empty.
window.openNewAssetModal = function(prefill = {}) {
    const p = prefill && typeof prefill === 'object' ? prefill : {};
    return Omnia.hardwareTriage.open({ ip: p.IP_Address || p.ip || '', mac: p.MAC_Address || p.mac || '', hostname: p.Nome || '' });
};
