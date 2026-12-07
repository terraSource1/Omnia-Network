// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia (session 19l): nightly automatic backup, in the backup card of Settings → System.
// GET /api/system/backup/auto           → {enabled, loop_running, hour, minute, keep, max_keep, next_run_at, last, copies}
// PUT /api/system/backup/auto/settings  {enabled, hour 0-23, minute 0-59, keep 1-30}
// Admin only (the server enforces it). settings_system.js holds the #auto-backup-panel slot;
// loadBackupsList() calls load(). File names and error texts are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/system/backup/auto';
    const state = { data: null, error: false, busy: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString(window.currentLang || undefined);
    }

    // the server's refusal codes (auto_backup/routes.rs), each with its own text
    const REFUSALS = {
        bad_json: 'autobackup.error.bad_json',
        bad_enabled: 'autobackup.error.bad_enabled',
        bad_hour: 'autobackup.error.bad_hour',
        bad_minute: 'autobackup.error.bad_minute',
        bad_keep: 'autobackup.error.bad_keep',
        unknown_field: 'autobackup.error.unknown_field',
        storage: 'autobackup.error.storage',
    };
    function refusalText(code) {
        return t(Object.prototype.hasOwnProperty.call(REFUSALS, code) ? REFUSALS[code] : 'autobackup.save_error');
    }

    function two(n) {
        return String(n).padStart(2, '0');
    }

    function renderLast(d) {
        const last = d.last;
        if (!last) return `<p class="restoretest-muted">${esc(t('autobackup.never_run'))}</p>`;
        if (last.status === 'ok') {
            return `<div class="restoretest-latest">
                <span class="restoretest-pill restoretest-ok">${esc(t('autobackup.status.ok'))}</span>
                <span>${esc(t('autobackup.last_ok', { date: when(last.at), file: last.file || '—', size: last.size_kb }))}</span>
            </div>`;
        }
        return `<div class="restoretest-latest">
            <span class="restoretest-pill restoretest-failed">${esc(t('autobackup.status.failed'))}</span>
            <span>${esc(t('autobackup.last_failed', { date: when(last.at), error: last.error || '—' }))}</span>
        </div>`;
    }

    function renderSchedule(d) {
        if (!d.loop_running) return `<p class="restoretest-banner">${esc(t('autobackup.loop_off'))}</p>`;
        if (!d.enabled) return `<p class="restoretest-muted">${esc(t('autobackup.disabled'))}</p>`;
        return `<p class="restoretest-muted">${esc(t('autobackup.next', { date: when(d.next_run_at) }))}</p>`;
    }

    function renderForm(d) {
        const busy = state.busy ? 'disabled' : '';
        return `
            <div class="restoretest-form">
                <label><input type="checkbox" id="autobackup-enabled" ${d.enabled ? 'checked' : ''} ${busy}> ${esc(t('autobackup.enabled'))}</label>
                <label>${esc(t('autobackup.time'))} <input type="time" id="autobackup-time" value="${esc(two(d.hour))}:${esc(two(d.minute))}" ${busy}></label>
                <label>${esc(t('autobackup.keep'))} <input type="number" id="autobackup-keep" min="1" max="${esc(d.max_keep)}" value="${esc(d.keep)}" ${busy}></label>
                <button type="button" class="btn" ${busy} data-on-click="OmniaAutoBackup.save">${esc(t('autobackup.save'))}</button>
            </div>`;
    }

    function render() {
        const slot = document.getElementById('auto-backup-panel');
        if (!slot) return;
        if (!isAdmin()) {
            slot.innerHTML = '';
            return;
        }
        if (state.error || !state.data) {
            slot.innerHTML = `<div class="restoretest-panel"><p class="restoretest-muted">${esc(t(state.error ? 'autobackup.load_error' : 'loading'))}</p></div>`;
            return;
        }
        const d = state.data;
        const copies = (d.copies || []).length;
        slot.innerHTML = `
            <div class="restoretest-panel" data-testid="auto-backup-panel">
                <div class="restoretest-title">💾 ${esc(t('autobackup.title'))}</div>
                <p class="restoretest-muted">${esc(t('autobackup.help', { keep: d.keep }))}</p>
                ${renderSchedule(d)}
                ${renderLast(d)}
                <p class="restoretest-muted">${esc(t('autobackup.copies', { count: copies, keep: d.keep }))}</p>
                ${renderForm(d)}
            </div>`;
    }

    async function load() {
        if (!isAdmin()) {
            render();
            return;
        }
        try {
            state.data = await Omnia.api.get(BASE);
            state.error = false;
        } catch (e) {
            console.debug('Automatic backup status not loaded', e);
            state.error = true;
        }
        render();
    }

    // "HH:MM" → [hour, minute], or null
    function parseTime(value) {
        const m = /^(\d{1,2}):(\d{2})$/.exec(String(value || '').trim());
        if (!m) return null;
        const hour = parseInt(m[1], 10);
        const minute = parseInt(m[2], 10);
        return hour <= 23 && minute <= 59 ? [hour, minute] : null;
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.data) return;
        const enabled = document.getElementById('autobackup-enabled');
        const time = parseTime((document.getElementById('autobackup-time') || {}).value);
        const keep = parseInt((document.getElementById('autobackup-keep') || {}).value, 10);
        if (!time || !Number.isInteger(keep) || keep < 1 || keep > state.data.max_keep) {
            toast(t('autobackup.invalid'), 'error');
            return;
        }
        const body = { enabled: !!(enabled && enabled.checked), hour: time[0], minute: time[1], keep: keep };
        state.busy = true;
        render();
        try {
            state.data = await Omnia.api.put(BASE + '/settings', body);
            toast(t('autobackup.saved'), 'success');
        } catch (e) {
            console.debug('Automatic backup settings not saved', e);
            if (!e || e.status !== 403) toast(refusalText(e && e.code), 'error');
        }
        state.busy = false;
        render();
    }

    window.OmniaAutoBackup = { load, save, render, parseTime };
})(window);
