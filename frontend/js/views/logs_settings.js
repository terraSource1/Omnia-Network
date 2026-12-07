// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: settings card of the logs view (syslog receiver and retention).
// GET /api/logs/settings; PUT /api/logs/settings is Admin only (the server enforces it too).
// The receiver listens on UDP 10514 only while switched on, and reads only the listed sources.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/logs/settings';
    // literal key table of the server's refusal codes
    const ERROR_KEYS = {
        invalid_body: 'logs.error.invalid_body', bad_bool: 'logs.error.bad_bool', bad_allow_list: 'logs.error.bad_allow_list',
        bad_retention: 'logs.error.bad_retention', bad_threshold: 'logs.error.bad_threshold', bad_window: 'logs.error.bad_window'
    };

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

    function renderReadOnly(d) {
        const allow = (d.syslog_allow || []).join(', ') || '—';
        return `<p>${esc(t(d.syslog_enabled ? 'logs.settings.syslog_on' : 'logs.settings.syslog_off'))}</p>
            <p class="logs-muted">${esc(t('logs.settings.allow_list'))}: ${esc(allow)}</p>
            <p class="logs-muted">🔒 ${esc(t('logs.settings.admin_only'))}</p>`;
    }

    function renderForm(d) {
        const busy = state.busy ? 'disabled' : '';
        const allow = (d.syslog_allow || []).join('\n');
        return `<div class="logs-settings-form">
            <label class="logs-toggle">
                <input type="checkbox" id="logs-syslog-enabled" ${d.syslog_enabled ? 'checked' : ''} ${busy}>
                ${esc(t('logs.settings.syslog_enabled'))}
            </label>
            <label>${esc(t('logs.settings.allow_list'))}
                <textarea id="logs-syslog-allow" rows="4" maxlength="4000" spellcheck="false" ${busy}>${esc(allow)}</textarea>
            </label>
            <p class="logs-muted">${esc(t('logs.settings.allow_help'))}</p>
            <label>${esc(t('logs.settings.retention'))}
                <input type="number" id="logs-retention" min="1" max="365" value="${Number(d.retention_days) || 30}" ${busy}>
            </label>
            <label>${esc(t('logs.settings.threshold'))}
                <input type="number" id="logs-threshold" min="3" max="100" value="${Number(d.brute_threshold) || 5}" ${busy}>
            </label>
            <label>${esc(t('logs.settings.window'))}
                <input type="number" id="logs-window" min="1" max="60" value="${Number(d.brute_window_minutes) || 5}" ${busy}>
            </label>
            <p class="logs-muted">${esc(t('logs.settings.brute_help'))}</p>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.settings.save">${esc(t('logs.settings.save'))}</button>
        </div>`;
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status !== 'ok' || !state.data) return `<p class="logs-warning">${esc(t('logs.settings.load_error'))}</p>`;
        return isAdmin() ? renderForm(state.data) : renderReadOnly(state.data);
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="settings-card logs-settings">
                <h3>⚙️ ${esc(t('logs.settings.title'))}</h3>
                <p class="logs-muted">${esc(t('logs.settings.help'))}</p>
                <div aria-live="polite">${renderBody()}</div>
            </section>`;
    }

    async function load() {
        const res = await Omnia.api.get(ENDPOINT, { withStatus: true }).catch(() => null);
        state.status = res && res.ok ? 'ok' : 'error';
        state.data = res && res.ok ? res.data : null;
        render();
    }

    function numberOf(id) {
        const el = state.slot.querySelector(id);
        return el ? Number(el.value) : NaN;
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.slot) return;
        const enabled = state.slot.querySelector('#logs-syslog-enabled');
        const allow = state.slot.querySelector('#logs-syslog-allow');
        const body = {
            syslog_enabled: !!(enabled && enabled.checked),
            syslog_allow: String(allow ? allow.value : '').split(/[\n,]/).map(s => s.trim()).filter(Boolean),
            retention_days: numberOf('#logs-retention'),
            brute_threshold: numberOf('#logs-threshold'),
            brute_window_minutes: numberOf('#logs-window')
        };
        state.busy = true;
        render();
        const res = await Omnia.api.put(ENDPOINT, body, { withStatus: true }).catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            state.data = res.data;
            toast(t('logs.settings.saved'), 'success');
            if (typeof state.onChange === 'function') state.onChange();
        } else if (!res || res.status !== 403) {
            const code = res && res.data && res.data.code;
            toast(ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t('logs.settings.save_error'), 'error');
        }
        render();
    }

    function mount(slot, onChange) {
        state.slot = slot;
        state.onChange = onChange;
        state.status = 'loading';
        render();
        load();
    }

    Omnia.logs = Omnia.logs || {};
    Omnia.logs.settings = { mount, save };
})(window);
