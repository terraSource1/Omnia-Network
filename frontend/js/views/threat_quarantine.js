// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: "Quarantined devices" panel (session 19l).
// GET /api/security/quarantined lists the devices in quarantine (filtered by the user's sites) with
// `enforcement`: `firewall` (the drop rules are in this server's firewall), `recorded_only` (the
// traffic is NOT blocked) or `unknown` (an isolation from before Omnia recorded it). An Admin lifts
// a quarantine with POST /api/security/threats/unblock, which removes the drop rules and the row;
// this panel stays reachable after the alert was archived or the 3D mitigation applied.
// Addresses, names and reasons come from the network and from users: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENFORCEMENT_KEYS = {
        firewall: 'threatnews.quarantine.enforcement.firewall',
        recorded_only: 'threatnews.quarantine.enforcement.recorded_only',
        unknown: 'threatnews.quarantine.enforcement.unknown'
    };
    const state = { slot: null, devices: null, error: false, busy: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    // `YYYY-MM-DD HH:MM:SS` in UTC, as SQLite's CURRENT_TIMESTAMP stores it
    function since(value) {
        const text = String(value || '');
        const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text) ? `${text.replace(' ', 'T')}Z` : text;
        return Omnia.threatNews.view ? Omnia.threatNews.view.when(iso) : text;
    }

    // the row key is the MAC, or `IP-<address>` when the device had none
    function macOf(device) {
        const key = String(device.mac_address || '');
        return key.startsWith('IP-') ? '' : key;
    }

    function enforcementBadge(value) {
        const kind = ENFORCEMENT_KEYS[value] ? value : 'unknown';
        return `<span class="tn-q-badge tn-q-${esc(kind)}">${esc(t(ENFORCEMENT_KEYS[kind]))}</span>`;
    }

    function deviceRow(device, index) {
        const mac = macOf(device);
        const name = device.hostname && device.hostname !== 'None' ? Omnia.storedValues.text(device.hostname) : '';
        const action = isAdmin()
            ? `<button type="button" class="btn btn-sm" data-on-click="Omnia.threatNews.quarantine.unblock" data-args="${esc(JSON.stringify([index]))}" ${state.busy ? 'disabled' : ''}>${esc(t('threatnews.quarantine.unblock'))}</button>`
            : '';
        return `<tr>
            <td>${esc(device.ip_address || '—')}</td>
            <td>${esc(name || '—')}${mac ? `<div class="tn-muted">${esc(mac)}</div>` : ''}${device.vendor ? `<div class="tn-muted">${esc(Omnia.storedValues.text(device.vendor))}</div>` : ''}</td>
            <td class="tn-muted">${esc(since(device.isolated_at))}${device.isolated_by ? `<div>${esc(t('threatnews.quarantine.by', { user: device.isolated_by }))}</div>` : ''}</td>
            <td>${esc(device.reason || '—')}</td>
            <td>${enforcementBadge(device.enforcement)}</td>
            <td>${action}</td>
        </tr>`;
    }

    function body() {
        if (state.error) return `<p class="tn-banner tn-banner-warn" role="alert">${esc(t('threatnews.quarantine.error'))}</p>`;
        if (!state.devices) return `<p class="tn-muted">${esc(t('loading'))}</p>`;
        if (!state.devices.length) return `<p class="tn-muted">${esc(t('threatnews.quarantine.none'))}</p>`;
        const cols = ['threatnews.quarantine.col.ip', 'threatnews.quarantine.col.device', 'threatnews.quarantine.col.since',
            'threatnews.quarantine.col.reason', 'threatnews.quarantine.col.firewall', 'threatnews.quarantine.col.actions']
            .map(key => `<th scope="col">${esc(t(key))}</th>`).join('');
        return `<div class="tn-table-wrap"><table class="tn-table"><thead><tr>${cols}</tr></thead>
            <tbody>${state.devices.map(deviceRow).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="tn-attacks glass-panel" aria-labelledby="tn-quarantine-title">
                <h3 id="tn-quarantine-title">${esc(t('threatnews.quarantine.title'))}</h3>
                <p class="tn-muted">${esc(t('threatnews.quarantine.intro'))}</p>
                ${body()}
            </section>`;
    }

    async function load() {
        try {
            const data = await Omnia.api.get('/api/security/quarantined');
            state.devices = data && Array.isArray(data.devices) ? data.devices : [];
            state.error = false;
        } catch (e) {
            console.debug('Quarantined devices not loaded', e);
            state.error = true;
        }
        render();
    }

    async function unblock(index) {
        const device = state.devices && state.devices[Number(index)];
        if (!device || state.busy) return;
        if (!isAdmin()) {
            window.showToast(t('permission_denied_action'), 'error', 5000);
            return;
        }
        const label = device.ip_address || macOf(device);
        const confirmed = await window.showConfirmDialog({
            title: t('threatnews.quarantine.confirm_title'),
            message: t('threatnews.quarantine.confirm_text', { device: label }),
            confirmText: t('threatnews.quarantine.unblock'),
            cancelText: t('cancel')
        });
        if (!confirmed) return;
        state.busy = true;
        render();
        try {
            await Omnia.api.post('/api/security/threats/unblock', { ip: device.ip_address || null, mac: macOf(device) || null });
            window.showToast(t('threatnews.quarantine.unblocked', { device: label }), 'success');
            if (typeof window.updateNetworkNotifications === 'function') window.updateNetworkNotifications();
        } catch (e) {
            window.showToast(t('threatnews.quarantine.unblock_failed'), 'error');
        } finally {
            state.busy = false;
        }
        await load();
    }

    function mount(slot) {
        state.slot = slot;
        state.devices = null;
        state.error = false;
        state.busy = false;
        render();
        return load();
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.quarantine = { mount, unblock };
})(window);
