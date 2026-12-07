// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2 (session 8b): scheduled backup restore test, in the backup card of Settings → System.
// GET  /api/system/backup/restore-test            → {enabled, env_enabled, weekday, hour, latest, history, space_factor, evidence_max_age_days}
// PUT  /api/system/backup/restore-test/settings   {enabled, weekday 1-7, hour 0-23}
// POST /api/system/backup/restore-test/run        → {result}
// All Admin only (the server enforces it). settings_system.js holds the #restore-test-panel slot and
// calls load() with the backup list. Backup names and SQLite messages are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/system/backup/restore-test';
    const HOURS = Array.from({ length: 24 }, (_, i) => i);
    const WEEKDAYS = [1, 2, 3, 4, 5, 6, 7];
    const STATUS_CLASS = { ok: 'restoretest-ok', failed: 'restoretest-failed', refused: 'restoretest-warn', no_backup: 'restoretest-warn' };
    const state = { data: null, error: false, busy: false, running: false };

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

    // ISO weekday (1 = Monday) in the interface language; 2026-11-02 is a Monday
    function weekdayName(d) {
        return new Date(2026, 10, 1 + d).toLocaleDateString(window.currentLang || undefined, { weekday: 'long' });
    }

    function hourLabel(h) {
        return String(h).padStart(2, '0') + ':00';
    }

    function statusPill(status) {
        const cls = STATUS_CLASS[status] || 'restoretest-warn';
        return `<span class="restoretest-pill ${cls}">${esc(t('restoretest.status.' + status))}</span>`;
    }

    function reasonText(row) {
        if (!row || row.status === 'ok') return '';
        const reason = t('restoretest.reason.' + row.reason);
        return row.detail ? `${reason} (${row.detail})` : reason;
    }

    function renderLatest(d) {
        const r = d.latest;
        if (!r) return `<p class="restoretest-muted">${esc(t('restoretest.never_run'))}</p>`;
        const facts = r.status === 'ok'
            ? t('restoretest.tables_rows', { tables: r.table_count, rows: r.row_count })
            : reasonText(r);
        return `
            <div class="restoretest-latest">
                ${statusPill(r.status)}
                <span>${esc(t('restoretest.last', { date: when(r.finished_at), by: t('restoretest.run_by.' + r.run_by) }))}</span>
                <span class="restoretest-muted">${esc(t('restoretest.backup', { name: r.backup_name || '—', date: when(r.backup_at) }))}</span>
                <span>${esc(facts)}</span>
            </div>`;
    }

    function renderForm(d) {
        if (!isAdmin()) return '';
        const busy = state.busy || state.running ? 'disabled' : '';
        const days = WEEKDAYS.map(w => `<option value="${w}" ${w === d.weekday ? 'selected' : ''}>${esc(weekdayName(w))}</option>`).join('');
        const hours = HOURS.map(h => `<option value="${h}" ${h === d.hour ? 'selected' : ''}>${hourLabel(h)}</option>`).join('');
        return `
            <div class="restoretest-form">
                <label><input type="checkbox" id="restoretest-enabled" ${d.enabled ? 'checked' : ''} ${busy}> ${esc(t('restoretest.enabled'))}</label>
                <label>${esc(t('restoretest.weekday'))} <select id="restoretest-weekday" ${busy}>${days}</select></label>
                <label>${esc(t('restoretest.hour'))} <select id="restoretest-hour" ${busy}>${hours}</select></label>
                <button type="button" class="btn" ${busy} data-on-click="OmniaRestoreTest.save">${esc(t('restoretest.save'))}</button>
                <button type="button" class="btn" ${busy} data-on-click="OmniaRestoreTest.runNow">${esc(state.running ? t('restoretest.running') : t('restoretest.run_now'))}</button>
            </div>`;
    }

    function renderHistory(d) {
        const rows = (d.history || []).slice(1);
        if (!rows.length) return '';
        const items = rows.map(r => `
            <li>${statusPill(r.status)} <span>${esc(when(r.finished_at))}</span>
                <span class="restoretest-muted">${esc(r.backup_name || '—')}</span>
                <span class="restoretest-muted">${esc(reasonText(r))}</span></li>`).join('');
        return `<details class="restoretest-history"><summary>${esc(t('restoretest.history'))}</summary><ul>${items}</ul></details>`;
    }

    function render() {
        const slot = document.getElementById('restore-test-panel');
        if (!slot) return;
        if (!isAdmin()) {
            slot.innerHTML = '';
            return;
        }
        if (state.error || !state.data) {
            slot.innerHTML = `<div class="restoretest-panel"><p class="restoretest-muted">${esc(t(state.error ? 'restoretest.load_error' : 'loading'))}</p></div>`;
            return;
        }
        const d = state.data;
        const envOff = d.env_enabled ? '' : `<p class="restoretest-banner">${esc(t('restoretest.env_off'))}</p>`;
        slot.innerHTML = `
            <div class="restoretest-panel">
                <div class="restoretest-title">🧪 ${esc(t('restoretest.title'))}</div>
                <p class="restoretest-muted">${esc(t('restoretest.help', { factor: d.space_factor, max: d.evidence_max_age_days }))}</p>
                ${envOff}
                ${renderLatest(d)}
                ${renderForm(d)}
                ${renderHistory(d)}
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
            console.debug('Restore test status not loaded', e);
            state.error = true;
        }
        render();
    }

    function selectedInt(id) {
        const el = document.getElementById(id);
        return el ? parseInt(el.value, 10) : NaN;
    }

    async function save() {
        if (!isAdmin() || state.busy) return;
        const enabled = document.getElementById('restoretest-enabled');
        const body = { enabled: !!(enabled && enabled.checked), weekday: selectedInt('restoretest-weekday'), hour: selectedInt('restoretest-hour') };
        if (!WEEKDAYS.includes(body.weekday) || !HOURS.includes(body.hour)) return;
        state.busy = true;
        render();
        try {
            const saved = await Omnia.api.put(BASE + '/settings', body);
            state.data = Object.assign({}, state.data, saved);
            toast(t('restoretest.saved'), 'success');
        } catch (e) {
            console.debug('Restore test settings not saved', e);
            if (!e || e.status !== 403) toast(t('restoretest.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function runNow() {
        if (!isAdmin() || state.running) return;
        state.running = true;
        render();
        try {
            const res = await Omnia.api.post(BASE + '/run', {});
            const ok = res && res.result && res.result.status === 'ok';
            toast(t(ok ? 'restoretest.run_done_ok' : 'restoretest.run_done_failed'), ok ? 'success' : 'error');
        } catch (e) {
            console.debug('Restore test not run', e);
            if (!e || e.status !== 403) toast(t('restoretest.run_error'), 'error');
        }
        state.running = false;
        await load();
    }

    window.OmniaRestoreTest = { load, save, runNow, render };
})(window);
