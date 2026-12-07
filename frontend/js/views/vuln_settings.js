// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: Admin card of the "Vulnerabilities" view.
// PUT /api/vuln/settings {enabled, osv_enabled, cisa_ics_enabled} (Admin; the server enforces it too) and
// POST /api/vuln/refresh (download what is due now). Non-admins see nothing here.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const state = { slot: null, data: null, busy: false, onChange: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function render() {
        if (!state.slot) return;
        if (!isAdmin() || !state.data) {
            state.slot.innerHTML = '';
            return;
        }
        const d = state.data;
        const busy = state.busy ? 'disabled' : '';
        const refresh = d.enabled && d.env_enabled
            ? `<button type="button" class="btn" ${busy || (d.running ? 'disabled' : '')} data-on-click="Omnia.vuln.settings.refresh">${esc(t('vuln.settings.refresh'))}</button>`
            : '';
        state.slot.innerHTML = `
            <section class="settings-card vuln-settings">
                <h3>⚙️ ${esc(t('vuln.settings.title'))}</h3>
                <div class="vuln-settings-form">
                    <label><input type="checkbox" id="vuln-enabled" ${d.enabled ? 'checked' : ''} ${busy}> ${esc(t('vuln.settings.enabled'))}</label>
                    <label><input type="checkbox" id="vuln-osv" ${d.osv_enabled ? 'checked' : ''} ${busy}> ${esc(t('vuln.settings.osv'))}</label>
                    <label><input type="checkbox" id="vuln-cisa-ics" ${d.cisa_ics_enabled ? 'checked' : ''} ${busy}> ${esc(t('vuln.settings.cisa_ics'))}</label>
                    <button type="button" class="btn btn-primary" ${busy} data-on-click="Omnia.vuln.settings.save">${esc(t('vuln.settings.save'))}</button>
                    ${refresh}
                </div>
                <p class="vuln-muted">${esc(t('vuln.settings.help'))}</p>
            </section>`;
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.slot) return;
        const enabled = state.slot.querySelector('#vuln-enabled');
        const osv = state.slot.querySelector('#vuln-osv');
        const cisaIcs = state.slot.querySelector('#vuln-cisa-ics');
        state.busy = true;
        render();
        try {
            await Omnia.api.put('/api/vuln/settings', {
                enabled: !!(enabled && enabled.checked),
                osv_enabled: !!(osv && osv.checked),
                cisa_ics_enabled: !!(cisaIcs && cisaIcs.checked)
            });
            toast(t('vuln.settings.saved'), 'success');
        } catch (e) {
            console.debug('Vulnerability settings not saved', e);
            if (!e || e.status !== 403) toast(t('vuln.settings.save_error'), 'error');
        }
        state.busy = false;
        if (typeof state.onChange === 'function') state.onChange();
    }

    async function refresh() {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        render();
        try {
            await Omnia.api.post('/api/vuln/refresh', {});
            toast(t('vuln.settings.refresh_started'), 'info');
        } catch (e) {
            console.debug('Vulnerability refresh refused', e);
            if (!e || e.status !== 403) toast(t('vuln.settings.refresh_error'), 'error');
        }
        state.busy = false;
        if (typeof state.onChange === 'function') state.onChange();
    }

    function mount(slot, status, onChange) {
        state.slot = slot;
        state.data = status;
        state.onChange = onChange;
        render();
    }

    Omnia.vuln = Omnia.vuln || {};
    Omnia.vuln.settings = { mount, save, refresh };
})(window);
