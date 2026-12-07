// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Scanner LAN: the Admin's list of subnets (session 9), scanned one /24 after another.
//   GET  /api/it-assets/scan-subnets          list, caps, hosts covered
//   PUT  /api/it-assets/scan-subnets          {subnets, max_hosts, confirm_public?} (Admin)
//   POST /api/it-assets/scan-subnets/run      {mode} → 202, runs in the background (Admin)
//   GET  /api/it-assets/scan-subnets/status   progress per subnet
//   POST /api/it-assets/scan-subnets/cancel   stops after the subnet in progress (Admin)
// fleet_scanner.js puts #scan-subnets-slot in the page and calls OmniaScanSubnets.mount().
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    'use strict';

    const BASE = '/api/it-assets/scan-subnets';
    const POLL_MS = 2000;
    const state = { settings: null, progress: null, errors: [], saving: false, pollTimer: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function slot() {
        return document.getElementById('scan-subnets-slot');
    }

    function errorText(err) {
        const entry = err.entry == null ? '' : String(err.entry);
        return t('scale.subnets.error.' + err.code, { entry, hosts: err.hosts, max: err.max, min: err.min });
    }

    function renderProgress() {
        const p = state.progress;
        if (!p || (!p.running && !p.finished_at)) return `<div class="scan-subnets-progress">${t('scale.subnets.idle')}</div>`;
        const head = p.running
            ? t('scale.subnets.running', { done: p.completed, total: p.total, current: p.current || '-' })
            : (p.cancelled ? t('scale.subnets.cancelled', { done: p.completed, total: p.total })
                           : t('scale.subnets.finished', { done: p.completed, total: p.total }));
        const rows = (p.done || []).map(d => `
            <li>${escapeHTML(d.subnet)}: ${t('scale.subnets.found', { found: Number(d.total_discovered) || 0, fresh: Number(d.new_count) || 0 })}</li>`).join('');
        const skipped = p.skipped_subnets > 0 ? `<div class="scan-subnets-warning">${t('scale.subnets.skipped', { count: p.skipped_subnets })}</div>` : '';
        return `<div class="scan-subnets-progress" role="status" aria-live="polite">
                <strong>${escapeHTML(head)}</strong>
                ${skipped}
                ${rows ? `<ul class="scan-subnets-done">${rows}</ul>` : ''}
            </div>`;
    }

    function renderBody() {
        const s = state.settings;
        if (!s) return `<span class="scan-subnets-hint">${t('loading')}</span>`;
        const admin = isAdmin();
        const off = !admin || state.saving ? 'disabled' : '';
        const running = !!(state.progress && state.progress.running);
        const errors = state.errors.length
            ? `<ul class="scan-subnets-errors" role="alert">${state.errors.map(e => `<li>${escapeHTML(errorText(e))}</li>`).join('')}</ul>`
            : '';
        return `
            <div class="scan-subnets-grid">
                <label class="scan-subnets-field">
                    <span>${t('scale.subnets.list_label')}</span>
                    <textarea id="scan-subnets-list" rows="4" spellcheck="false" autocomplete="off" ${off}
                        placeholder="192.0.2.0/24&#10;198.51.100.0/24" aria-describedby="scan-subnets-help">${escapeHTML((s.subnets || []).join('\n'))}</textarea>
                </label>
                <div class="scan-subnets-side">
                    <label class="scan-subnets-field">
                        <span>${t('scale.subnets.max_hosts_label')}</span>
                        <input type="number" id="scan-subnets-max" min="${Number(s.min_hosts)}" max="${Number(s.max_hosts_cap)}" step="1" value="${Number(s.max_hosts)}" ${off}>
                    </label>
                    <span class="scan-subnets-hint">${t('scale.subnets.cap_hint', { cap: Number(s.max_hosts_cap) })}${s.lite ? ' ' + t('scale.subnets.lite_hint') : ''}</span>
                    <span class="scan-subnets-hint">${t('scale.subnets.covered', { hosts: Number(s.hosts), chunks: Number(s.chunks) })}</span>
                </div>
            </div>
            <div id="scan-subnets-help" class="scan-subnets-hint">${admin ? t('scale.subnets.help', { min_prefix: Number(s.min_prefix), max: Number(s.max_entries) }) : t('scale.subnets.read_only')}</div>
            ${errors}
            <div class="scan-subnets-actions">
                <button class="panel-btn" data-on-click="OmniaScanSubnets.save" ${off}>${t('scale.subnets.save')}</button>
                <button class="panel-btn primary" data-on-click="OmniaScanSubnets.run" ${!admin || running || !(s.subnets || []).length ? 'disabled' : ''}>${t('scale.subnets.run')}</button>
                <button class="panel-btn" data-on-click="OmniaScanSubnets.cancel" ${!admin || !running ? 'disabled' : ''}>${t('scale.subnets.cancel')}</button>
            </div>
            ${renderProgress()}`;
    }

    function render() {
        const el = slot();
        if (!el) return;
        el.innerHTML = `
            <div class="workspace-panel scan-subnets-panel">
                <strong class="scan-subnets-title">🗺️ ${t('scale.subnets.title')}</strong>
                <div class="scan-subnets-hint">${t('scale.subnets.subtitle')}</div>
                ${renderBody()}
            </div>`;
    }

    async function loadProgress() {
        state.progress = await Omnia.api.get(BASE + '/status', { orNull: true });
    }

    function stopPolling() {
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.pollTimer = null;
    }

    // polls while a run is in progress and this panel is on screen
    function schedulePoll() {
        stopPolling();
        if (!state.progress || !state.progress.running) return;
        state.pollTimer = setTimeout(async () => {
            if (!slot()) return stopPolling();
            try { await loadProgress(); } catch (e) { /* server unreachable: try again */ }
            render();
            if (state.progress && !state.progress.running && typeof Omnia.fleet.loadLatestScanState === 'function') {
                Omnia.fleet.loadLatestScanState();
            }
            schedulePoll();
        }, POLL_MS);
    }

    async function mount() {
        if (!slot()) return;
        state.errors = [];
        render();
        try {
            const [settings] = await Promise.all([Omnia.api.get(BASE, { orNull: true }), loadProgress()]);
            state.settings = settings;
        } catch (e) {
            state.settings = null;
        }
        if (!state.settings) {
            const el = slot();
            if (el) el.innerHTML = '';
            return;
        }
        render();
        schedulePoll();
    }

    function readForm() {
        const list = document.getElementById('scan-subnets-list');
        const max = document.getElementById('scan-subnets-max');
        const subnets = (list ? list.value : '').split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
        const maxHosts = max ? parseInt(max.value, 10) : NaN;
        return { subnets, max_hosts: Number.isInteger(maxHosts) ? maxHosts : null };
    }

    async function put(body) {
        return Omnia.api.put(BASE, body, { withStatus: true });
    }

    async function save() {
        if (!isAdmin() || state.saving) return;
        const body = readForm();
        state.saving = true;
        state.errors = [];
        try {
            let res = await put(body);
            const errors = (res.data && res.data.errors) || [];
            if (res.status === 400 && errors.length && errors.every(e => e.code === 'public_needs_confirm')) {
                const list = errors.map(e => String(e.entry)).join(', ');
                if (await window.showConfirmDialog({ message: t('scale.subnets.confirm_public', { list }), variant: 'warning', confirmText: t('scale.subnets.save') })) {
                    res = await put(Object.assign({}, body, { confirm_public: true }));
                }
            }
            if (res.ok) {
                state.settings = res.data;
                toast(t('scale.subnets.saved'), 'success');
            } else {
                state.errors = (res.data && res.data.errors) || [{ code: 'generic' }];
            }
        } catch (e) {
            toast(t('scale.subnets.save_error'), 'error');
        } finally {
            state.saving = false;
            render();
        }
    }

    async function run() {
        if (!isAdmin()) return;
        const modeSel = document.getElementById('lan-scan-mode-select');
        const mode = modeSel && modeSel.value === 'passive' ? 'passive' : 'standard';
        try {
            const res = await Omnia.api.post(BASE + '/run', { mode }, { withStatus: true });
            if (res.status === 409) toast(t('scale.subnets.busy'), 'warning');
            else if (!res.ok) toast(t('scale.subnets.run_error'), 'error');
            await loadProgress();
        } catch (e) {
            toast(t('scale.subnets.run_error'), 'error');
        }
        render();
        schedulePoll();
    }

    async function cancel() {
        if (!isAdmin()) return;
        try {
            await Omnia.api.post(BASE + '/cancel', {}, { orNull: true });
            toast(t('scale.subnets.cancel_requested'), 'info');
        } catch (e) {
            toast(t('scale.subnets.run_error'), 'error');
        }
    }

    window.OmniaScanSubnets = { mount, save, run, cancel };
})();
