// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: settings card of the "Unauthorized devices" view.
// GET /api/rogue/settings (switch, interval 30-60 s, caps, Lite profile, environment switch);
// PUT /api/rogue/settings is Admin only (the server enforces it too). Non-admins see the state only.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/rogue/settings';
    const INTERVALS = [30, 45, 60];

    const state = { slot: null, data: null, status: 'loading', busy: false, onChange: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function renderCaps(d) {
        const c = d.caps || {};
        return `<p class="rogue-muted">${esc(t('rogue.settings.caps', {
            neighbours: Number(c.neighbours) || 0, rows: Number(c.rows) || 0,
            alerts: Number(c.alerts_per_cycle) || 0, randomised: Number(c.randomised_per_hour) || 0
        }))}${d.lite ? ' ' + esc(t('rogue.settings.lite')) : ''}</p>`;
    }

    function renderForm(d) {
        if (!isAdmin()) return `<p class="rogue-muted">🔒 ${esc(t('rogue.settings.admin_only'))}</p>`;
        const busy = state.busy ? 'disabled' : '';
        const options = INTERVALS.map(s => `<option value="${s}" ${Number(d.interval_secs) === s ? 'selected' : ''}>${esc(t('rogue.settings.every', { secs: s }))}</option>`).join('');
        return `<div class="rogue-settings-form">
            <label class="rogue-settings-toggle">
                <input type="checkbox" id="rogue-enabled" ${d.enabled ? 'checked' : ''} ${busy}>
                ${esc(t('rogue.settings.enabled'))}
            </label>
            <label>${esc(t('rogue.settings.interval'))}
                <select id="rogue-interval" ${busy}>${options}</select>
            </label>
            <button type="button" class="btn btn-primary" ${busy} data-on-click="Omnia.rogue.settings.save">${esc(t('rogue.settings.save'))}</button>
        </div>`;
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status !== 'ok' || !state.data) return `<p>${esc(t('rogue.settings.load_error'))}</p>`;
        const d = state.data;
        const env = d.env_enabled ? '' : `<p class="rogue-warning" role="alert">${esc(t('rogue.settings.env_off'))}</p>`;
        return `${env}${renderForm(d)}${renderCaps(d)}<p class="rogue-muted">${esc(t('rogue.settings.help'))}</p>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="settings-card rogue-settings">
                <h3>⚙️ ${esc(t('rogue.settings.title'))}</h3>
                <div aria-live="polite">${renderBody()}</div>
            </section>`;
    }

    async function load() {
        const res = await Omnia.api.get(ENDPOINT, { withStatus: true }).catch(() => null);
        state.status = res && res.ok ? 'ok' : 'error';
        state.data = res && res.ok ? res.data : null;
        render();
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.slot) return;
        const enabled = state.slot.querySelector('#rogue-enabled');
        const interval = state.slot.querySelector('#rogue-interval');
        const body = { enabled: !!(enabled && enabled.checked), interval_secs: Number(interval && interval.value) };
        state.busy = true;
        render();
        try {
            state.data = await Omnia.api.put(ENDPOINT, body);
            toast(t('rogue.settings.saved'), 'success');
            if (typeof state.onChange === 'function') state.onChange();
        } catch (e) {
            console.debug('Rogue settings: saving failed', e);
            if (!e || e.status !== 403) toast(t('rogue.settings.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    function mount(slot, onChange) {
        state.slot = slot;
        state.onChange = onChange;
        state.status = 'loading';
        render();
        load();
    }

    Omnia.rogue = Omnia.rogue || {};
    Omnia.rogue.settings = { mount, save };
})(window);
