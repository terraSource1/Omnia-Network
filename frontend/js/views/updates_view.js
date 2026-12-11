// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): Settings → "Updates" tab, Admin only. Every /api/updates/ route is Admin
// only on the server; other users get no tab and this module sends no request for them.
// Reads GET /api/updates/status, /api/updates/history and /api/updates/housekeeping; writes the settings,
// "Check now", download, install (after a confirm that explains backup, restart and rollback), dismiss of
// a rolled-back install, and the weekly cleanup settings and "Run now".
// The "Import from file" section (session 19g, offline servers) is updates_import*.js.
// Omnia never installs a new version by itself: only the Admin's click on Install does.
// Renderers: updates_cards.js (main card), updates_panels.js (rules, cleanup, history);
// restart polling: updates_restart.js; topbar badge: updates_badge.js; labels: updates_labels.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STATUS_POLL_MS = 3000;
    const HK_RELOAD_MS = 15000;
    const HISTORY_LIMIT = 20;

    const state = {
        root: null, status: null, history: null, historyKind: '', hk: null, loadError: false,
        busy: false, restarting: false, slowMinutes: 0, pollTimer: null
    };

    const ui = () => Omnia.updates.ui;
    const labels = () => Omnia.updates.labels;
    const esc = value => ui().esc(value);

    function attached() {
        return !!state.root && state.root.isConnected !== false;
    }

    function stopPoll() {
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.pollTimer = null;
    }

    function render() {
        if (!attached()) return;
        const main = state.status
            ? Omnia.updates.cards.main({ status: state.status, busy: state.busy, restarting: state.restarting, slowMinutes: state.slowMinutes })
            : '';
        const loadError = state.loadError
            ? `<p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.load_error'))}</p>`
            : '';
        const panels = state.status && !state.restarting
            ? `${Omnia.updates.panels.rules(state.status)}
                ${Omnia.updates.importer ? Omnia.updates.importer.html(state.status) : ''}
                ${Omnia.updates.panels.housekeeping(state.hk, state.busy)}
                ${Omnia.updates.panels.history(state.history, state.historyKind)}`
            : '';
        state.root.innerHTML = `
            <div class="settings-card updates-view" id="updates-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>⬆️</span> ${esc(t('updates.title'))}</h3>
                        <p>${esc(t('updates.subtitle'))}</p>
                    </div>
                </div>
                <p class="updates-privacy">🔒 ${esc(t('updates.privacy'))}</p>
                ${loadError}
                ${main}
                ${panels}
            </div>`;
    }

    // ------------------------------------------------------------------ loading

    function applyStatus(data) {
        state.status = data && typeof data === 'object' ? data : null;
        if (!state.status) return;
        if (Omnia.updates.badge) Omnia.updates.badge.remember(state.status);
        if (state.status.state === 'installing' && !state.restarting) beginRestart();
        if (state.status.state === 'downloading') scheduleStatusPoll();
    }

    async function loadStatus() {
        const res = await ui().request('GET', '/api/updates/status');
        state.loadError = !res.ok;
        if (res.ok) applyStatus(res.data);
        return res;
    }

    async function loadHistory() {
        const kind = state.historyKind ? `&kind=${encodeURIComponent(state.historyKind)}` : '';
        try {
            const res = await ui().request('GET', `/api/updates/history?limit=${HISTORY_LIMIT}${kind}`);
            state.history = res.ok && Array.isArray(res.data.items) ? res.data.items : null;
        } catch (e) {
            state.history = null;
        }
    }

    async function loadHousekeeping() {
        try {
            const res = await ui().request('GET', '/api/updates/housekeeping');
            state.hk = res.ok ? res.data : null;
        } catch (e) {
            state.hk = null;
        }
    }

    async function load() {
        try {
            await Promise.all([loadStatus(), loadHistory(), loadHousekeeping()]);
        } catch (e) {
            console.debug('Update status not loaded', e);
            state.loadError = true;
        }
        render();
    }

    // while a download runs: the status every few seconds, then the result
    function scheduleStatusPoll() {
        if (state.pollTimer || !attached()) return;
        state.pollTimer = setTimeout(pollStatus, STATUS_POLL_MS);
    }

    async function pollStatus() {
        state.pollTimer = null;
        if (!attached()) return;
        try {
            await loadStatus();
        } catch (e) {
            console.debug('Update status not loaded', e);
        }
        const now = state.status && state.status.state;
        if (now !== 'downloading') {
            if (now === 'ready') ui().toast(t('updates.toast.ready', { version: String(state.status.latest ? state.status.latest.version : '') }));
            else ui().toast(t('updates.toast.download_failed'), 'error');
            await loadHistory();
        }
        render();
    }

    // ------------------------------------------------------------------ actions

    async function withBusy(work) {
        if (state.busy) return;
        state.busy = true;
        render();
        try {
            await work();
        } catch (e) {
            console.debug('Update request failed', e);
            ui().toast(t('updates.error.generic'), 'error');
        }
        state.busy = false;
        render();
    }

    function refuse(res) {
        if (res.status !== 403) ui().toast(ui().refusalText(res.data), 'error');
    }

    // a refused download or install: the reason, then the status again; a 422 also names the manual
    // reason (top-level `reason`), shown even if the status answer does not carry it yet
    async function refusedStep(res) {
        refuse(res);
        await loadStatus();
        const reason = res.data && typeof res.data.reason === 'string' ? res.data.reason : '';
        if (res.status === 422 && reason && state.status) {
            state.status = { ...state.status, can_self_update: false, manual_reason: reason };
        }
    }

    function checkNow() {
        return withBusy(async () => {
            const res = await ui().request('POST', '/api/updates/check');
            if (!res.ok) return refuse(res);
            applyStatus(res.data);
            const s = state.status || {};
            if (s.last_check_code === 'not_found') ui().toast(t('updates.no_release_published'), 'info');
            else if (ui().errorText(s.last_check_code)) ui().toast(ui().errorText(s.last_check_code), 'error');
            else if (s.latest && s.latest.version) ui().toast(t('updates.toast.check_new', { version: String(s.latest.version) }), 'info');
            else ui().toast(t('updates.up_to_date'));
        });
    }

    function saveSettings(change) {
        const s = state.status;
        if (!s) return undefined;
        const body = { channel: s.channel, check_enabled: !!s.check_enabled, rules_auto: !!s.rules_auto, ...change };
        return withBusy(async () => {
            const res = await ui().request('PUT', '/api/updates/settings', body);
            if (!res.ok) return refuse(res);
            applyStatus(res.data);
            ui().toast(t('updates.settings_saved'));
        });
    }

    function setChannel(value) {
        if (!ui().has(labels().CHANNEL, value)) return undefined;
        return saveSettings({ channel: value });
    }

    function setCheckEnabled(checked) {
        return saveSettings({ check_enabled: checked === true });
    }

    function setRulesAuto(checked) {
        return saveSettings({ rules_auto: checked === true });
    }

    function latestVersion() {
        const latest = state.status && state.status.latest;
        return latest && typeof latest.version === 'string' ? latest.version : '';
    }

    function download() {
        const version = latestVersion();
        if (!version) return undefined;
        return withBusy(async () => {
            const res = await ui().request('POST', '/api/updates/download', { version });
            if (!res.ok) {
                await refusedStep(res);
                return;
            }
            ui().toast(t('updates.toast.download_started'), 'info');
            state.status = { ...state.status, state: 'downloading' };
            scheduleStatusPoll();
        });
    }

    function confirmDetails() {
        const items = ['updates.confirm.backup', 'updates.confirm.restart', 'updates.confirm.rollback']
            .map(key => `<li>${esc(t(key))}</li>`).join('');
        return `<ul class="updates-confirm-list">${items}</ul>`;
    }

    async function confirmInstall(version) {
        if (typeof window.showConfirmDialog !== 'function') return false;
        return window.showConfirmDialog({
            title: t('updates.confirm.title', { version }),
            message: t('updates.confirm.message', { from: String(state.status.version || ''), to: version }),
            detailsHtml: confirmDetails(),
            confirmText: t('updates.confirm.button'),
            variant: 'warning',
            icon: '⬆️'
        });
    }

    function beginRestart() {
        stopPoll();
        state.restarting = true;
        state.slowMinutes = 0;
        Omnia.updates.restart.start(onSlow);
    }

    // version: the one just imported from a file (updates_import.js); otherwise the available one
    async function install(version = latestVersion()) {
        if (typeof version !== 'string' || !version || state.busy) return;
        if (!(await confirmInstall(version))) return;
        await withBusy(async () => {
            const res = await ui().request('POST', '/api/updates/install', { version });
            if (!res.ok) {
                await refusedStep(res);
                return;
            }
            beginRestart();
        });
    }

    function dismiss() {
        return withBusy(async () => {
            const res = await ui().request('POST', '/api/updates/dismiss');
            if (!res.ok) return refuse(res);
            await Promise.all([loadStatus(), loadHistory()]);
        });
    }

    async function setHistoryKind(value) {
        state.historyKind = ui().has(labels().KIND, value) ? value : '';
        await loadHistory();
        render();
    }

    // ------------------------------------------------------------------ weekly cleanup

    function dayValue(id, min) {
        const el = state.root && state.root.querySelector(`#${id}`);
        const raw = el ? String(el.value).trim() : '';
        const days = /^\d+$/.test(raw) ? Number(raw) : NaN;
        return Number.isSafeInteger(days) && days >= min ? days : null;
    }

    function saveHousekeeping() {
        const P = Omnia.updates.panels;
        const threatDays = dayValue('updates-hk-threat-days', P.MIN_THREAT_DAYS);
        const logDays = dayValue('updates-hk-log-days', P.MIN_LOG_DAYS);
        if (threatDays === null) return ui().toast(t('updates.hk.too_low', { min: P.MIN_THREAT_DAYS }), 'error');
        if (logDays === null) return ui().toast(t('updates.hk.too_low', { min: P.MIN_LOG_DAYS }), 'error');
        const enabledEl = state.root.querySelector('#updates-hk-enabled');
        const body = { enabled: !!(enabledEl && enabledEl.checked), threat_days: threatDays, log_days: logDays };
        return withBusy(async () => {
            const res = await ui().request('PUT', '/api/updates/housekeeping', body);
            if (!res.ok) return refuse(res);
            if (res.data && typeof res.data.threat_days === 'number') state.hk = res.data;
            else await loadHousekeeping();
            ui().toast(t('updates.hk.saved'));
        });
    }

    function runHousekeeping() {
        return withBusy(async () => {
            const res = await ui().request('POST', '/api/updates/housekeeping/run');
            if (!res.ok) return refuse(res);
            ui().toast(t('updates.hk.started'), 'info');
            setTimeout(async () => {
                if (!attached()) return;
                await Promise.all([loadHousekeeping(), loadHistory()]);
                render();
            }, HK_RELOAD_MS);
        });
    }

    // ------------------------------------------------------------------ mount

    // Settings → Updates pane; nothing for other users
    function renderTab(ctx) {
        if (!ui().isAdmin()) return '';
        const active = ctx && ctx.activeTab === 'updates';
        return `<div id="settings-tab-updates" class="settings-tab-pane ${active ? 'active' : ''}">
                <div id="updates-root" class="updates-root"></div>
            </div>`;
    }

    function onSlow(minutes) {
        state.slowMinutes = minutes;
        render();
    }

    async function mount(root) {
        if (!root || !ui().isAdmin()) return;
        stopPoll();
        // Settings drawn again while Omnia restarts (language change…): keep waiting for the server
        if (Omnia.updates.restart.isRunning() && state.status) {
            state.root = root;
            Omnia.updates.restart.setOnSlow(onSlow);
            render();
            return;
        }
        Object.assign(state, { root, status: null, history: null, hk: null, loadError: false, busy: false, restarting: false, slowMinutes: 0 });
        if (Omnia.updates.importer) Omnia.updates.importer.reset();
        await load();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderSettingsUpdatesTab = renderTab;
    Omnia.updates = Omnia.updates || {};
    Omnia.updates.view = {
        mount, checkNow, setChannel, setCheckEnabled, setRulesAuto, download, install, dismiss,
        setHistoryKind, saveHousekeeping, runHousekeeping, snapshot: () => state,
        // for the import section (updates_import.js): draw again, or load everything again
        refresh: render, reload: load
    };
})(window);
