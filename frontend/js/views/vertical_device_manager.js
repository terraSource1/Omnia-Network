// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - vertical presets shared by the batch device modules.
// The smart device modal that registered a device from a department or a room is gone (session 19j):
// every "add device" button opens the New hardware window (hardware_triage_modal.js).

(function() {

    function getLang() {
        return (window.currentLang || (typeof localStorage !== 'undefined' && (localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language'))) || 'en').toLowerCase();
    }

    let _cachedPresets = null;

    async function loadPresets() {
        if (_cachedPresets) return _cachedPresets;
        try {
            const data = await Omnia.api.get('/api/fleet/vertical-presets', { orNull: true });
            if (data) _cachedPresets = data.presets || [];
        } catch(e) {}
        return _cachedPresets || [];
    }

    // Shared with vertical_device_batch.js
    Omnia.verticalDevices = Object.assign(Omnia.verticalDevices || {}, { getLang, loadPresets });

})();
