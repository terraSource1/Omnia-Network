// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: view "Unauthorized devices" (route "dispositivi-non-autorizzati").
// GET /api/rogue/devices lists the MACs the neighbour-table watch found that no registry knows.
// An Admin decides for each one: "register" and "quarantine" confirm the Autopilot proposals the
// watch wrote (POST /api/automations/log/:id/confirm, the existing handlers do the work; a lapsed
// proposal is written again with POST /api/rogue/devices/:mac/propose); "ignore" marks the MAC
// (POST /api/rogue/devices/:mac/ignore) and rejects its open proposals. Nothing happens by itself.
// Vendor and hostname come from the network (attacker data): every server value is escaped.
// The Admin settings card is in views/rogue_settings.js (Omnia.rogue.settings).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/rogue/devices';
    const LOG = '/api/automations/log';
    const OPEN = ['proposed', 'awaiting_confirmation'];
    // literal key tables (the unused-key check reads keys as written)
    const RISK_KEYS = { low: 'rogue.risk.low', unknown: 'rogue.risk.unknown', suspicious: 'rogue.risk.suspicious' };
    const STATE_KEYS = {
        open: 'rogue.state.open', baseline: 'rogue.state.baseline', registered: 'rogue.state.registered',
        quarantined: 'rogue.state.quarantined', ignored: 'rogue.state.ignored'
    };
    const COLUMNS = [
        'rogue.col.mac', 'rogue.col.ip', 'rogue.col.vendor', 'rogue.col.hostname', 'rogue.col.switch_port',
        'rogue.col.risk', 'rogue.col.seen', 'rogue.col.state', 'rogue.col.actions'
    ];
    const FILTER_KEYS = { open: 'rogue.filter.open', all: 'rogue.filter.all' };
    const KIND_KEYS = {
        register: { action: 'rogue.action.register', confirm: 'rogue.confirm.register', none: 'rogue.no_proposal.register', done: 'rogue.done.register', failed: 'rogue.failed.register' },
        quarantine: { action: 'rogue.action.quarantine', confirm: 'rogue.confirm.quarantine', none: 'rogue.no_proposal.quarantine', done: 'rogue.done.quarantine', failed: 'rogue.failed.quarantine' }
    };

    const state = { root: null, data: null, status: 'loading', busy: new Set(), filter: 'open' };

    Omnia.rogue = Omnia.rogue || {};

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // server times are Unix seconds
    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString();
    }

    function stateOf(d) {
        if (d.registered) return 'registered';
        if (d.quarantined) return 'quarantined';
        if (d.status === 'ignored') return 'ignored';
        if (d.status === 'baseline') return 'baseline';
        return 'open';
    }

    function shown() {
        const devices = (state.data && Array.isArray(state.data.devices)) ? state.data.devices : [];
        return state.filter === 'all' ? devices : devices.filter(d => ['open', 'baseline'].includes(stateOf(d)));
    }

    function riskBadge(d) {
        const risk = RISK_KEYS[d.risk] ? d.risk : 'unknown';
        return `<span class="rogue-risk rogue-risk-${esc(risk)}">${esc(t(RISK_KEYS[risk]))}</span>`;
    }

    function flags(d) {
        const out = [];
        if (d.randomised) out.push(`<span class="rogue-flag" title="${esc(t('rogue.flag.randomised_help'))}">${esc(t('rogue.flag.randomised'))}</span>`);
        if (d.muted) out.push(`<span class="rogue-flag" title="${esc(t('rogue.flag.muted_help'))}">${esc(t('rogue.flag.muted'))}</span>`);
        return out.join(' ');
    }

    function actionButtons(d) {
        const s = stateOf(d);
        if (!isAdmin() || !['open', 'baseline'].includes(s)) return '';
        const mac = esc(JSON.stringify([d.mac]));
        const busy = state.busy.has(d.mac) ? 'disabled' : '';
        return `<div class="rogue-actions">
            <button type="button" class="btn" ${busy} data-on-click="Omnia.rogue.register" data-args="${mac}">${esc(t('rogue.action.register'))}</button>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.rogue.ignore" data-args="${mac}">${esc(t('rogue.action.ignore'))}</button>
            <button type="button" class="btn btn-danger" ${busy} data-on-click="Omnia.rogue.quarantine" data-args="${mac}">${esc(t('rogue.action.quarantine'))}</button>
        </div>`;
    }

    function deviceRow(d) {
        const s = stateOf(d);
        return `<tr>
            <td><code>${esc(d.mac)}</code> ${flags(d)}</td>
            <td><code>${esc(d.ip)}</code></td>
            <td>${esc(d.vendor || '—')}</td>
            <td>${esc(d.hostname || '—')}</td>
            <td>${esc(d.switch_port || t('rogue.port_unknown'))}</td>
            <td>${riskBadge(d)}</td>
            <td>${esc(when(d.first_seen))}<br><span class="rogue-muted">${esc(when(d.last_seen))}</span></td>
            <td><span class="rogue-state rogue-state-${esc(s)}">${esc(t(STATE_KEYS[s]))}</span></td>
            <td>${actionButtons(d)}</td>
        </tr>`;
    }

    function renderTable() {
        const devices = shown();
        if (!devices.length) return `<p class="rogue-empty">${esc(t(state.filter === 'all' ? 'rogue.empty_all' : 'rogue.empty_open'))}</p>`;
        const head = COLUMNS.map(key => `<th scope="col">${esc(t(key))}</th>`).join('');
        return `<div class="rogue-table-wrap"><table class="rogue-table"><thead><tr>${head}</tr></thead>
            <tbody>${devices.map(deviceRow).join('')}</tbody></table></div>`;
    }

    function renderWatchState() {
        const s = (state.data && state.data.settings) || {};
        let key = 'rogue.watch.on';
        if (!s.env_enabled) key = 'rogue.watch.env_off';
        else if (!s.enabled) key = 'rogue.watch.off';
        const cycle = s.last_cycle;
        const last = cycle ? t('rogue.watch.last_cycle', { when: when(cycle.at), count: Number(cycle.neighbours) || 0 }) : '';
        return `<p class="rogue-watch-state ${s.enabled && s.env_enabled ? 'is-on' : 'is-off'}">${esc(t(key, { secs: Number(s.interval_secs) || 0 }))} ${esc(last)}</p>`;
    }

    function renderFilter() {
        return ['open', 'all'].map(f => `
            <button type="button" class="btn" aria-pressed="${state.filter === f}"
                data-on-click="Omnia.rogue.setFilter" data-args="${esc(JSON.stringify([f]))}">${esc(t(FILTER_KEYS[f]))}</button>`).join('');
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status === 'error' || !state.data) return `<p>${esc(t('rogue.load_error'))}</p>`;
        return `${renderWatchState()}
            <div class="rogue-toolbar">${renderFilter()}
                <button type="button" class="btn" data-on-click="Omnia.rogue.load">${esc(t('rogue.refresh'))}</button></div>
            ${renderTable()}`;
    }

    function render() {
        const slot = state.root && state.root.querySelector('#rogue-devices-body');
        if (slot) slot.innerHTML = renderBody();
    }

    async function load() {
        try {
            state.data = await Omnia.api.get(ENDPOINT);
            state.status = 'ok';
        } catch (e) {
            console.debug('Rogue devices: loading failed', e);
            state.status = 'error';
        }
        render();
    }

    function device(mac) {
        return ((state.data && state.data.devices) || []).find(d => d.mac === mac) || null;
    }

    async function withBusy(mac, work) {
        if (!isAdmin() || state.busy.has(mac)) return;
        state.busy.add(mac);
        render();
        try {
            await work();
        } catch (e) {
            console.debug('Rogue devices: action failed', e);
            toast(t('rogue.action_error'), 'error');
        }
        state.busy.delete(mac);
        await load();
    }

    // the open proposal of this kind, written again when it lapsed
    async function openEntry(d, kind) {
        const idKey = kind + '_entry';
        if (d[idKey] && OPEN.includes(d[kind + '_status'])) return d[idKey];
        const res = await Omnia.api.post(`${ENDPOINT}/${encodeURIComponent(d.mac)}/propose`);
        return res && res[idKey] ? res[idKey] : null;
    }

    async function confirmEntry(id) {
        const res = await Omnia.api.post(`${LOG}/${encodeURIComponent(id)}/confirm`, undefined, { withStatus: true });
        if (!res.ok) return false;
        return !(res.data && res.data.status === 'failed');
    }

    async function decide(mac, kind) {
        const d = device(mac);
        const keys = KIND_KEYS[kind];
        if (!d || !keys) return;
        const ok = await window.showConfirmDialog({
            message: t(keys.confirm, { mac: d.mac, ip: d.ip }),
            confirmText: t(keys.action)
        });
        if (!ok) return;
        await withBusy(mac, async () => {
            const id = await openEntry(d, kind);
            if (!id) {
                toast(t(keys.none), 'error');
                return;
            }
            toast(t(await confirmEntry(id) ? keys.done : keys.failed), 'info');
        });
    }

    async function ignore(mac) {
        const d = device(mac);
        if (!d) return;
        const ok = await window.showConfirmDialog({ message: t('rogue.confirm.ignore', { mac: d.mac }), confirmText: t('rogue.action.ignore') });
        if (!ok) return;
        await withBusy(mac, async () => {
            const res = await Omnia.api.post(`${ENDPOINT}/${encodeURIComponent(d.mac)}/ignore`);
            for (const kind of ['register', 'quarantine']) {
                const id = res && res[kind + '_entry'];
                if (id && OPEN.includes(d[kind + '_status'])) {
                    await Omnia.api.post(`${LOG}/${encodeURIComponent(id)}/reject`, undefined, { orNull: true });
                }
            }
            toast(t('rogue.done.ignore'), 'success');
        });
    }

    function setFilter(filter) {
        state.filter = filter === 'all' ? 'all' : 'open';
        render();
    }

    async function renderRogueDevicesView(container) {
        state.root = container;
        state.status = 'loading';
        container.innerHTML = `
            <div class="glass-panel rogue-view">
                <header class="rogue-header">
                    <h2>🛡️ ${esc(t('rogue.title'))}</h2>
                    <p>${esc(t('rogue.subtitle'))}</p>
                </header>
                <div id="rogue-settings-slot"></div>
                <div id="rogue-devices-body" aria-live="polite"></div>
            </div>`;
        render();
        if (Omnia.rogue.settings) Omnia.rogue.settings.mount(container.querySelector('#rogue-settings-slot'), load);
        await load();
    }

    Object.assign(Omnia.rogue, {
        load,
        setFilter,
        ignore,
        register: (mac) => decide(mac, 'register'),
        quarantine: (mac) => decide(mac, 'quarantine')
    });
    window.renderRogueDevicesView = renderRogueDevicesView;
})(window);
