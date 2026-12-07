// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: Wazuh connector card of the logs view (optional, off by default).
// GET and PUT /api/logs/wazuh and POST /api/logs/wazuh/test are Admin only (the settings name the
// indexer URL and account); other roles see only that an administrator sets it up.
// Omnia reads the alerts a Wazuh indexer already holds over HTTPS and imports them as events;
// nothing is sent to Wazuh but the search. The password is sealed on the server and never sent
// back ({"set": true}); its field is a masked text field (class omnia-secret, see CLAUDE.md).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/logs/wazuh';
    // literal key tables of the server's codes
    const ERROR_KEYS = {
        invalid_body: 'logs.error.invalid_body', bad_bool: 'logs.error.bad_bool', bad_url: 'wazuh.error.bad_url',
        bad_username: 'wazuh.error.bad_username', bad_password: 'wazuh.error.bad_password',
        bad_fingerprint: 'wazuh.error.bad_fingerprint', bad_interval: 'wazuh.error.bad_interval',
        incomplete: 'wazuh.error.incomplete', wazuh_off: 'wazuh.env_off'
    };
    const STATUS_KEYS = {
        ok: 'wazuh.status.ok', bad_url: 'wazuh.status.bad_url', incomplete: 'wazuh.status.incomplete',
        secret_unreadable: 'wazuh.status.secret_unreadable', dns_failed: 'wazuh.status.dns_failed',
        target_not_allowed: 'wazuh.status.target_not_allowed', fingerprint_mismatch: 'wazuh.status.fingerprint_mismatch',
        bad_fingerprint: 'wazuh.status.bad_fingerprint', timeout: 'wazuh.status.timeout', tls_failed: 'wazuh.status.tls_failed',
        connect_failed: 'wazuh.status.connect_failed', auth_failed: 'wazuh.status.auth_failed',
        index_missing: 'wazuh.status.index_missing', bad_status: 'wazuh.status.bad_status', too_large: 'wazuh.status.too_large',
        bad_response: 'wazuh.status.bad_response', store_failed: 'wazuh.status.store_failed'
    };

    const state = { slot: null, data: null, status: 'loading', busy: false, testResult: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function statusText(code) {
        if (!code) return t('wazuh.status.never');
        return STATUS_KEYS[code] ? t(STATUS_KEYS[code]) : t('wazuh.status.unknown');
    }

    function renderLastRun(d) {
        const when = Number(d.last_run) > 0 ? new Date(Number(d.last_run) * 1000).toLocaleString() : '—';
        const cls = d.last_status === 'ok' ? 'logs-state' : (d.last_status ? 'logs-warning' : 'logs-muted');
        return `<p class="${cls}">${esc(t('wazuh.last_run', { when, status: statusText(d.last_status) }))}</p>
            <p class="logs-muted">${esc(t('wazuh.imported', { n: Number(d.imported_total) || 0 }))}</p>`;
    }

    function renderForm(d) {
        const busy = state.busy ? 'disabled' : '';
        const passwordSet = d.password && d.password.set;
        const test = state.testResult
            ? `<p class="${state.testResult === 'ok' ? 'logs-state' : 'logs-warning'}" role="status">${esc(statusText(state.testResult))}</p>`
            : '';
        return `<div class="logs-settings-form">
            <label class="logs-toggle">
                <input type="checkbox" id="wazuh-enabled" ${d.enabled ? 'checked' : ''} ${busy}>
                ${esc(t('wazuh.enabled'))}
            </label>
            <label>${esc(t('wazuh.url'))}
                <input type="text" id="wazuh-url" maxlength="253" placeholder="https://192.0.2.20:9200" value="${esc(d.url)}" autocomplete="off" spellcheck="false" ${busy}>
            </label>
            <label>${esc(t('wazuh.username'))}
                <input type="text" id="wazuh-username" maxlength="128" value="${esc(d.username)}" autocomplete="off" spellcheck="false" ${busy}>
            </label>
            <label>${esc(t('wazuh.password'))}
                <input type="text" class="omnia-secret" id="wazuh-password" maxlength="256" autocomplete="off" spellcheck="false"
                    placeholder="${esc(t(passwordSet ? 'wazuh.password_set' : 'wazuh.password_unset'))}" ${busy}>
            </label>
            <label>${esc(t('wazuh.fingerprint'))}
                <input type="text" id="wazuh-fingerprint" maxlength="100" value="${esc(d.fingerprint)}" autocomplete="off" spellcheck="false" ${busy}>
            </label>
            <p class="logs-muted">${esc(t('wazuh.fingerprint_help'))}</p>
            <label>${esc(t('wazuh.interval'))}
                <input type="number" id="wazuh-interval" min="1" max="60" value="${Number(d.interval_minutes) || 5}" ${busy}>
            </label>
            <div class="fim-actions">
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.wazuh.save">${esc(t('wazuh.save'))}</button>
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.wazuh.test">${esc(t('wazuh.test'))}</button>
            </div>
            ${test}
        </div>`;
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status === 'admin_only') return `<p class="logs-muted">🔒 ${esc(t('wazuh.admin_only'))}</p>`;
        if (state.status !== 'ok' || !state.data) return `<p class="logs-warning">${esc(t('wazuh.load_error'))}</p>`;
        const d = state.data;
        const env = d.env_enabled ? '' : `<p class="logs-warning" role="alert">${esc(t('wazuh.env_off'))}</p>`;
        const summary = `<p>${esc(t(d.enabled ? 'wazuh.state_on' : 'wazuh.state_off'))}</p>${renderLastRun(d)}`;
        const form = isAdmin() ? renderForm(d) : `<p class="logs-muted">🔒 ${esc(t('wazuh.admin_only'))}</p>`;
        return `${env}${summary}${form}`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="settings-card wazuh-card">
                <h3>🛰️ ${esc(t('wazuh.title'))}</h3>
                <p class="logs-muted">${esc(t('wazuh.help'))}</p>
                <div aria-live="polite">${renderBody()}</div>
            </section>`;
    }

    async function load() {
        if (!isAdmin()) {
            state.status = 'admin_only';
            render();
            return;
        }
        const res = await Omnia.api.get(ENDPOINT, { withStatus: true }).catch(() => null);
        state.status = res && res.ok ? 'ok' : 'error';
        state.data = res && res.ok ? res.data : null;
        render();
    }

    function field(id) {
        const el = state.slot.querySelector(id);
        return el ? String(el.value || '') : '';
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.slot) return;
        const enabled = state.slot.querySelector('#wazuh-enabled');
        const body = {
            enabled: !!(enabled && enabled.checked),
            url: field('#wazuh-url').trim(),
            username: field('#wazuh-username').trim(),
            fingerprint: field('#wazuh-fingerprint').trim(),
            interval_minutes: Number(field('#wazuh-interval'))
        };
        const password = field('#wazuh-password');
        if (password) body.password = password;
        state.busy = true;
        render();
        const res = await Omnia.api.put(ENDPOINT, body, { withStatus: true }).catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            state.data = res.data;
            state.testResult = null;
            toast(t('wazuh.saved'), 'success');
        } else if (!res || res.status !== 403) {
            const code = res && res.data && res.data.code;
            toast(ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t('wazuh.save_error'), 'error');
        }
        render();
    }

    async function test() {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        state.testResult = null;
        render();
        const res = await Omnia.api.post(ENDPOINT + '/test', {}, { withStatus: true }).catch(() => null);
        state.busy = false;
        if (res && res.ok && res.data) {
            state.testResult = String(res.data.status || '');
        } else if (!res || res.status !== 403) {
            const code = res && res.data && res.data.code;
            toast(ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t('wazuh.test_error'), 'error');
        }
        render();
    }

    function mount(slot) {
        state.slot = slot;
        state.status = 'loading';
        state.testResult = null;
        render();
        load();
    }

    Omnia.logs = Omnia.logs || {};
    Omnia.logs.wazuh = { mount, save, test };
})(window);
