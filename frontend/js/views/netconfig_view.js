// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Network configurations: view "configurazioni-rete" (session 4e, Admin only: Administrator and IT Manager).
// Omnia keeps a read-only copy of the running configuration of switches, routers and firewalls, with its
// history and differences (as Oxidized/RANCID do). It only reads: it never sends a configuration command.
// This module draws the page, the daily backup settings (GET/PUT /api/netconfig/settings {hour, enabled})
// and the device list (GET /api/netconfig/devices): status, last backup, versions, last change, and the
// actions backup now (POST .../:id/backup-now), edit and host key (netconfig_form.js), history
// (netconfig_history.js) and delete (DELETE .../:id after a confirmation: the history goes too).
// Every /api/netconfig/ route is Admin only: other users get a short explanation and no request.
// Device names, addresses, users and errors are typed by admins or come from devices: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // profile id -> locale key of its name (the contract's profiles, same order)
    const PROFILE = {
        cisco_ios: 'netconfig.profile.cisco_ios',
        cisco_nxos: 'netconfig.profile.cisco_nxos',
        cisco_asa: 'netconfig.profile.cisco_asa',
        hp_procurve: 'netconfig.profile.hp_procurve',
        aruba_os: 'netconfig.profile.aruba_os',
        mikrotik: 'netconfig.profile.mikrotik',
        generic: 'netconfig.profile.generic'
    };
    // derived status -> locale key
    const STATUS = {
        ok: 'netconfig.status.ok',
        failing: 'netconfig.status.failing',
        hostkey: 'netconfig.status.hostkey',
        never: 'netconfig.status.never'
    };
    const COLUMNS = ['netconfig.col.name', 'netconfig.col.address', 'netconfig.col.profile', 'netconfig.col.last_backup',
        'netconfig.col.status', 'netconfig.col.versions', 'netconfig.col.last_change', 'netconfig.col.actions'];
    const LIMITS = ['netconfig.limit.read_only', 'netconfig.limit.ssh_only', 'netconfig.limit.secrets', 'netconfig.limit.not_audit'];
    const HOURS = Array.from({ length: 24 }, (_, h) => h);

    const state = { root: null, devices: [], settings: null, loaded: false, error: false, busy: {} };

    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);

    function esc(value) {
        return window.escapeHTML(value === null || value === undefined ? '' : String(value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 5000);
    }

    // Seconds since the epoch or an ISO date, in the user's language; '' and null as "never"
    function when(value) {
        if (value === null || value === undefined || value === '') return t('netconfig.never');
        const n = Number(value);
        const date = Number.isFinite(n) && n > 0 ? new Date(n * 1000) : new Date(String(value));
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(window.currentLang || undefined);
    }

    // The text of a refused request: the server's short code next to our own text, never raw HTML
    function refusalText(data, fallback) {
        const body = data || {};
        if (body.msg && typeof window.serverText === 'function') {
            const text = window.serverText(body.msg, '');
            if (text) return text;
        }
        const code = typeof body.detail === 'string' ? body.detail : (typeof body.code === 'string' ? body.code : '');
        return /^[a-z0-9_.-]{1,64}$/i.test(code) ? `${fallback} (${code})` : fallback;
    }

    function profileName(id) {
        return has(PROFILE, id) ? t(PROFILE[id]) : String(id === null || id === undefined ? '' : id);
    }

    function statusOf(d) {
        if (d.host_key_accepted === false) return 'hostkey';
        if (!d.last_run_at && !d.last_status) return 'never';
        return d.last_status === 'ok' ? 'ok' : 'failing';
    }

    function devices() {
        return state.devices;
    }

    function deviceById(id) {
        const n = Number(id);
        return state.devices.find(d => Number(d.id) === n) || null;
    }

    function settings() {
        return state.settings;
    }

    async function loadDevices() {
        try {
            const res = await Omnia.api.get(`/api/netconfig/devices`, { withStatus: true });
            const data = res && res.ok ? res.data : null;
            state.error = !res || !res.ok;
            state.devices = Array.isArray(data) ? data : (data && Array.isArray(data.devices) ? data.devices : []);
        } catch (e) {
            console.debug('Network config devices not loaded', e);
            state.error = true;
            state.devices = [];
        }
        state.loaded = true;
    }

    async function loadSettings() {
        try {
            const res = await Omnia.api.get(`/api/netconfig/settings`, { withStatus: true });
            state.settings = res && res.ok && res.data && typeof res.data === 'object' ? res.data : null;
        } catch (e) {
            console.debug('Network config settings not loaded', e);
            state.settings = null;
        }
    }

    // ---------- device list ----------

    function statusCell(d) {
        const status = statusOf(d);
        const paused = d.enabled === false ? ` <span class="nc-badge">${esc(t('netconfig.status.paused'))}</span>` : '';
        const error = status === 'failing' && d.last_error ? `<div class="nc-error-text">${esc(d.last_error)}</div>` : '';
        return `<span class="nc-status nc-status-${esc(status)}">${esc(t(STATUS[status]))}</span>${paused}${error}`;
    }

    function actions(d) {
        const id = Number(d.id);
        const busy = state.busy[id] ? 'disabled' : '';
        const args = esc(JSON.stringify([id]));
        const hostKey = d.host_key_accepted === false
            ? `<button type="button" class="btn" ${busy} data-on-click="Omnia.netconfig.form.checkHostKey" data-args="${args}">${esc(t('netconfig.action.host_key'))}</button>`
            : `<button type="button" class="btn" ${busy} data-on-click="Omnia.netconfig.view.backupNow" data-args="${args}">${esc(t('netconfig.action.backup_now'))}</button>`;
        return `<div class="nc-actions">
            ${hostKey}
            <button type="button" class="btn" data-on-click="Omnia.netconfig.history.open" data-args="${args}">${esc(t('netconfig.action.history'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.netconfig.form.open" data-args="${args}">${esc(t('netconfig.action.edit'))}</button>
            <button type="button" class="btn danger" ${busy} data-on-click="Omnia.netconfig.view.remove" data-args="${args}">${esc(t('netconfig.action.delete'))}</button>
        </div>`;
    }

    function row(d) {
        const port = Number(d.port) && Number(d.port) !== 22 ? `:${Number(d.port)}` : '';
        return `<tr>
            <td><strong>${esc(d.name || '—')}</strong></td>
            <td><code>${esc(d.address)}${esc(port)}</code><div class="vuln-muted">${esc(d.username)}</div></td>
            <td>${esc(profileName(d.profile))}</td>
            <td>${esc(when(d.last_run_at))}</td>
            <td>${statusCell(d)}</td>
            <td>${Number(d.versions_count) || 0}</td>
            <td>${esc(when(d.last_change_at))}</td>
            <td>${actions(d)}</td>
        </tr>`;
    }

    function tableHtml() {
        if (!state.loaded) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        if (!state.devices.length) return `<p class="vuln-muted">${esc(t('netconfig.devices.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table nc-table"><thead><tr>${head}</tr></thead>
            <tbody>${state.devices.map(row).join('')}</tbody></table></div>`;
    }

    function refreshTable() {
        const table = state.root && state.root.querySelector('#nc-devices-table');
        if (table) table.innerHTML = tableHtml();
        const err = state.root && state.root.querySelector('#nc-load-error');
        if (err) err.hidden = !state.error;
    }

    // ---------- settings ----------

    function settingsHtml() {
        const s = state.settings;
        if (!s) return `<p class="vuln-muted">${esc(t('netconfig.settings.unavailable'))}</p>`;
        const hour = Number(s.hour);
        const options = HOURS.map(h => `<option value="${Number(h)}"${h === hour ? ' selected' : ''}>${esc(String(h).padStart(2, '0'))}:00</option>`).join('');
        return `<div class="nc-settings-row">
            <label class="nc-check"><input type="checkbox" id="nc-set-enabled"${s.enabled ? ' checked' : ''}> ${esc(t('netconfig.settings.enabled'))}</label>
            <label class="nc-field-inline" for="nc-set-hour">${esc(t('netconfig.settings.hour'))}
                <select id="nc-set-hour">${options}</select></label>
            <button type="button" class="btn" data-on-click="Omnia.netconfig.view.saveSettings">${esc(t('netconfig.settings.save'))}</button>
        </div>
        <p class="vuln-muted">${esc(t('netconfig.settings.help'))}</p>`;
    }

    function refreshSettings() {
        const slot = state.root && state.root.querySelector('#nc-settings-body');
        if (slot) slot.innerHTML = settingsHtml();
    }

    async function saveSettings() {
        if (!isAdmin() || !state.root) return;
        const hourEl = state.root.querySelector('#nc-set-hour');
        const enabledEl = state.root.querySelector('#nc-set-enabled');
        const hour = Number(hourEl ? hourEl.value : NaN);
        if (!Number.isInteger(hour) || hour < 0 || hour > 23) {
            toast(t('netconfig.settings.bad_hour'), 'error');
            return;
        }
        const body = { hour, enabled: !!(enabledEl && enabledEl.checked) };
        try {
            const res = await Omnia.api.put(`/api/netconfig/settings`, body, { withStatus: true });
            if (res.ok) {
                state.settings = { ...(state.settings || {}), ...body, ...(res.data && typeof res.data === 'object' ? res.data : {}) };
                toast(t('netconfig.settings.saved'), 'success');
                refreshSettings();
            } else if (res.status !== 403) {
                toast(refusalText(res.data, t('netconfig.toast.failed')), 'error');
            }
        } catch (e) {
            console.debug('Network config settings not saved', e);
            toast(t('netconfig.toast.failed'), 'error');
        }
    }

    // ---------- page ----------

    function limitsBox() {
        const items = LIMITS.map(k => `<li>${esc(t(k))}</li>`).join('');
        return `<details class="nc-limits"><summary>${esc(t('netconfig.limits_title'))}</summary><ul>${items}</ul></details>`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <section class="workspace-panel nc-view" aria-labelledby="nc-title">
                <div class="nc-header">
                    <h2 id="nc-title">${esc(t('netconfig.title'))}</h2>
                    <p class="vuln-muted">${esc(t('netconfig.subtitle'))}</p>
                </div>
                <p class="vuln-banner vuln-banner-info nc-read-only" role="note">🔒 ${esc(t('netconfig.read_only_notice'))}</p>
                ${limitsBox()}
                <details class="nc-settings" open>
                    <summary>${esc(t('netconfig.settings.title'))}</summary>
                    <div id="nc-settings-body">${settingsHtml()}</div>
                </details>
                <div class="nc-toolbar">
                    <span class="vuln-muted">${esc(t('netconfig.devices.help'))}</span>
                    <span class="nc-toolbar-actions">
                        <button type="button" class="btn primary" data-on-click="Omnia.netconfig.form.open">${esc(t('netconfig.action.add'))}</button>
                        <button type="button" class="btn" data-on-click="Omnia.netconfig.view.reload">${esc(t('netconfig.refresh'))}</button>
                    </span>
                </div>
                <p id="nc-load-error" class="vuln-banner vuln-banner-warn" role="alert" hidden>${esc(t('netconfig.load_error'))}</p>
                <div id="nc-form-slot"></div>
                <div id="nc-devices-table" aria-live="polite">${tableHtml()}</div>
                <div id="nc-history-slot"></div>
            </section>`;
        Omnia.netconfig.form.mountInto(state.root.querySelector('#nc-form-slot'));
        Omnia.netconfig.history.mountInto(state.root.querySelector('#nc-history-slot'));
        refreshTable();
    }

    async function reload() {
        await loadDevices();
        refreshTable();
    }

    async function withBusy(id, work) {
        const n = Number(id);
        if (!deviceById(n) || state.busy[n]) return;
        state.busy[n] = true;
        refreshTable();
        try {
            await work(n);
        } finally {
            delete state.busy[n];
            refreshTable();
        }
    }

    function backupNow(id) {
        if (!isAdmin()) return undefined;
        return withBusy(id, async n => {
            try {
                const res = await Omnia.api.post(`/api/netconfig/devices/${n}/backup-now`, {}, { withStatus: true });
                if (res.ok) toast(t('netconfig.toast.backup_done'), 'success');
                else if (res.status === 409) toast(refusalText(res.data, t('netconfig.toast.backup_running')), 'warning');
                else if (res.status !== 403) toast(refusalText(res.data, t('netconfig.toast.backup_failed')), 'error');
            } catch (e) {
                console.debug('Network config backup not started', e);
                toast(t('netconfig.toast.failed'), 'error');
            }
            await loadDevices();
        });
    }

    async function remove(id) {
        const device = deviceById(id);
        if (!isAdmin() || !device || typeof window.showConfirmDialog !== 'function') return;
        const ok = await window.showConfirmDialog({
            title: t('netconfig.delete.title'),
            message: t('netconfig.delete.message', { name: String(device.name || device.address || '') }),
            variant: 'danger'
        });
        if (!ok) return;
        await withBusy(id, async n => {
            try {
                const res = await Omnia.api.delete(`/api/netconfig/devices/${n}`, undefined, { withStatus: true });
                if (res.ok) {
                    toast(t('netconfig.toast.deleted'), 'success');
                    Omnia.netconfig.history.closeFor(n);
                } else if (res.status !== 403) {
                    toast(t('netconfig.toast.failed'), 'error');
                }
            } catch (e) {
                console.debug('Network config device not deleted', e);
                toast(t('netconfig.toast.failed'), 'error');
            }
        });
        await reload();
    }

    async function renderNetconfigView(container) {
        state.root = container;
        if (!isAdmin()) {
            container.innerHTML = `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('netconfig.admin_only'))}</p>`;
            return;
        }
        state.devices = [];
        state.settings = null;
        state.loaded = false;
        state.error = false;
        state.busy = {};
        render();
        await Promise.all([loadDevices(), loadSettings()]);
        refreshSettings();
        refreshTable();
    }

    Omnia.netconfig = Omnia.netconfig || {};
    Omnia.netconfig.labels = { PROFILE, STATUS };
    Omnia.netconfig.ui = { esc, isAdmin, toast, when, refusalText, profileName, statusOf };
    Omnia.netconfig.view = {
        render: renderNetconfigView, reload, backupNow, remove, saveSettings,
        devices, deviceById, settings, isLoaded: () => state.loaded
    };
})(window);
