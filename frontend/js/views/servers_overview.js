// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Server area: the overview of every server (session 20b-srv B), the first page of the
// "Server" view. One card per server whatever reports it (GET /api/servers/overview): this
// machine and the Python server agent nodes, the Omnia agents that are servers (PCs on request),
// the hosts of the SSH inventory. Status colour, the latest measured CPU/RAM/disk (bars) and load,
// open alerts, last sign of life; filters (status, source, site), search, sort; auto-refresh every
// 15 s while the tab is visible and the page is shown. A value that was not measured is "—".
// "Details" opens the single-server page (nodes), the agent detail or the SSH inventory detail
// below the grid; an Admin can remove a node. Every server value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const URL_BASE = '/api/servers/overview';
    const REFRESH_MS = 15000;
    const STALE_SECS = 600;
    const WARN = 75;
    const CRIT = 90;
    // literal key tables (the unused-key check reads keys as written)
    const STATUS_KEYS = { online: 'servers_overview.status.online', offline: 'servers_overview.status.offline', unknown: 'servers_overview.status.unknown' };
    const SOURCE_KEYS = { node: 'servers_overview.source.node', agent: 'servers_overview.source.agent', ssh: 'servers_overview.source.ssh' };
    const SORT_KEYS = { status: 'servers_overview.sort.status', name: 'servers_overview.sort.name', cpu: 'servers_overview.sort.cpu', mem: 'servers_overview.sort.mem', disk: 'servers_overview.sort.disk', alerts: 'servers_overview.sort.alerts' };
    const METRIC_KEYS = { cpu: 'servers_overview.metric.cpu', mem: 'servers_overview.metric.mem', disk: 'servers_overview.metric.disk' };
    const ERROR_KEYS = { node_not_found: 'servers_overview.error.node_not_found', local_node: 'servers_overview.error.local_node' };
    const STATUS_ORDER = { offline: 0, unknown: 1, online: 2 };

    const state = {
        slot: null, servers: [], summary: null, host: null, status: 'idle', timer: null, seq: 0,
        filter: { status: '', source: '', site: '', q: '' }, sort: 'status', pcs: false, refreshedAt: 0
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function num(v) {
        return typeof v === 'number' && isFinite(v) ? v : null;
    }

    function ago(epoch) {
        const at = num(epoch);
        if (at === null) return t('servers_overview.never');
        const secs = Math.max(0, Math.round(Date.now() / 1000 - at));
        if (secs < 60) return t('servers_overview.ago_seconds', { n: secs });
        if (secs < 3600) return t('servers_overview.ago_minutes', { n: Math.floor(secs / 60) });
        if (secs < 86400) return t('servers_overview.ago_hours', { n: Math.floor(secs / 3600) });
        return t('servers_overview.ago_days', { n: Math.floor(secs / 86400) });
    }

    function level(value) {
        if (value === null) return 'none';
        return value >= CRIT ? 'crit' : value >= WARN ? 'warn' : 'ok';
    }

    // the rows the filters, the search and the sort leave, in order
    function visible() {
        const f = state.filter;
        const q = f.q.toLowerCase();
        const rows = state.servers.filter(s =>
            (!f.status || s.status === f.status) && (!f.source || s.source === f.source) && (!f.site || s.site === f.site) &&
            (!q || [s.name, s.ip, s.os, s.site].some(v => String(v || '').toLowerCase().includes(q))));
        const metric = key => s => num(s.metrics && s.metrics[key]);
        const by = {
            status: (a, b) => (STATUS_ORDER[a.status] ?? 3) - (STATUS_ORDER[b.status] ?? 3) || (b.alerts || 0) - (a.alerts || 0),
            name: () => 0,
            alerts: (a, b) => (b.alerts || 0) - (a.alerts || 0)
        };
        const desc = get => (a, b) => (get(b) ?? -1) - (get(a) ?? -1);
        const cmp = by[state.sort] || desc(metric(state.sort));
        return rows.slice().sort((a, b) => cmp(a, b) || String(a.name || '').localeCompare(String(b.name || '')));
    }

    function bar(key, value) {
        const v = num(value);
        const shown = v === null ? '—' : `${v.toFixed(1)} %`;
        const meter = v === null
            ? '<span class="srv-ov-bar srv-ov-bar-none"></span>'
            : `<meter class="srv-ov-bar srv-ov-${esc(level(v))}" min="0" max="100" low="${WARN}" high="${CRIT}" optimum="0" value="${esc(v)}"></meter>`;
        return `<div class="srv-ov-metric"><span class="srv-ov-metric-label">${esc(t(METRIC_KEYS[key]))}</span>${meter}<span class="srv-ov-metric-value">${esc(shown)}</span></div>`;
    }

    function card(s) {
        const m = s.metrics || {};
        const load = num(m.load1);
        const measured = num(s.measured_at);
        const stale = measured !== null && Date.now() / 1000 - measured > STALE_SECS;
        const args = esc(JSON.stringify([s.source, String(s.id)]));
        const remove = s.source === 'node' && s.id !== 'local' && isAdmin()
            ? `<button type="button" class="btn srv-ov-remove" data-on-click="Omnia.serversOverview.remove" data-args="${args}">${esc(t('servers_overview.remove'))}</button>` : '';
        const alerts = s.alerts > 0 ? `<span class="srv-ov-alerts">${esc(t(Number(s.alerts) === 1 ? 'servers_overview.alerts_one' : 'servers_overview.alerts', { n: s.alerts }))}</span>` : '';
        const pc = s.kind === 'pc' ? `<span class="srv-ov-badge">${esc(t('servers_overview.pc'))}</span>` : '';
        // missing updates of an Omnia agent (views/server_updates_badge.js)
        const updates = Omnia.serverUpdates ? Omnia.serverUpdates.badge(s) : '';
        // a server still on the shared agent token (views/server_agent_tokens.js, T-013)
        const legacy = Omnia.serverAgentTokens ? Omnia.serverAgentTokens.badge(s) : '';
        const name = s.source === 'node' && s.id === 'local' ? t('servers_overview.this_server', { name: s.name }) : s.name;
        return `<article class="srv-ov-card srv-ov-${esc(s.status)}">
                <header class="srv-ov-card-head">
                    <span class="srv-ov-dot" aria-hidden="true"></span>
                    <div class="srv-ov-title"><h3>${esc(name || s.ip || s.id)}</h3>
                        <span class="srv-ov-sub">${esc([s.ip, s.site].filter(Boolean).join(' · '))}</span></div>
                    <span class="srv-ov-status">${esc(t(STATUS_KEYS[s.status] || STATUS_KEYS.unknown))}</span>
                </header>
                <div class="srv-ov-tags"><span class="srv-ov-badge">${esc(t(SOURCE_KEYS[s.source] || SOURCE_KEYS.node))}</span>${pc}${alerts}${updates}${legacy}</div>
                <p class="srv-ov-os">${esc(s.os || '—')}</p>
                ${bar('cpu', m.cpu)}${bar('mem', m.mem)}${bar('disk', m.disk)}
                <div class="srv-ov-foot">
                    <span>${esc(t('servers_overview.load'))}: <strong>${esc(load === null ? '—' : load.toFixed(2))}</strong></span>
                    <span>${esc(t('servers_overview.last_seen', { when: ago(s.last_seen) }))}</span>
                </div>
                ${stale ? `<p class="srv-ov-stale">${esc(t('servers_overview.stale', { when: ago(measured) }))}</p>` : ''}
                <div class="srv-ov-actions">
                    <button type="button" class="btn" data-on-click="Omnia.serversOverview.details" data-args="${args}">${esc(t('servers_overview.details'))}</button>${remove}
                </div>
            </article>`;
    }

    function options(values, current, labelOf) {
        return values.map(v => `<option value="${esc(v)}"${v === current ? ' selected' : ''}>${esc(labelOf(v))}</option>`).join('');
    }

    function siteOptions() {
        const sites = [...new Set(state.servers.map(s => s.site).filter(Boolean))].sort();
        return `<option value="">${esc(t('servers_overview.filter.all_sites'))}</option>${options(sites, state.filter.site, v => v)}`;
    }

    function renderToolbar() {
        const f = state.filter;
        return `<div class="srv-ov-toolbar">
                <input id="srv-ov-search" type="search" class="srv-ov-search" value="${esc(f.q)}" autocomplete="off" spellcheck="false"
                    placeholder="${esc(t('servers_overview.search'))}" aria-label="${esc(t('servers_overview.search'))}" data-on-input="Omnia.serversOverview.search">
                <select id="srv-ov-status" aria-label="${esc(t('servers_overview.filter.status'))}" data-on-change="Omnia.serversOverview.setFilter" data-args='["status", "$value"]'>
                    <option value="">${esc(t('servers_overview.filter.all_status'))}</option>${options(Object.keys(STATUS_KEYS), f.status, v => t(STATUS_KEYS[v]))}</select>
                <select id="srv-ov-source" aria-label="${esc(t('servers_overview.filter.source'))}" data-on-change="Omnia.serversOverview.setFilter" data-args='["source", "$value"]'>
                    <option value="">${esc(t('servers_overview.filter.all_sources'))}</option>${options(Object.keys(SOURCE_KEYS), f.source, v => t(SOURCE_KEYS[v]))}</select>
                <select id="srv-ov-site" aria-label="${esc(t('servers_overview.filter.site'))}" data-on-change="Omnia.serversOverview.setFilter" data-args='["site", "$value"]'>${siteOptions()}</select>
                <select id="srv-ov-sort" aria-label="${esc(t('servers_overview.sort.label'))}" data-on-change="Omnia.serversOverview.setSort" data-args='["$value"]'>
                    ${options(Object.keys(SORT_KEYS), state.sort, v => t(SORT_KEYS[v]))}</select>
                <label class="srv-ov-check"><input type="checkbox" id="srv-ov-pcs"${state.pcs ? ' checked' : ''} data-on-change="Omnia.serversOverview.togglePcs"> ${esc(t('servers_overview.show_pcs'))}</label>
            </div>`;
    }

    function renderSummary() {
        const s = state.summary || {};
        const chip = (key, cls, n) => `<span class="srv-ov-chip ${esc(cls)}"><strong>${esc(Number(n) || 0)}</strong> ${esc(t(key))}</span>`;
        return `${chip('servers_overview.summary.total', '', s.total)}${chip(STATUS_KEYS.online, 'srv-ov-online', s.online)}${chip(STATUS_KEYS.offline, 'srv-ov-offline', s.offline)}${chip(STATUS_KEYS.unknown, 'srv-ov-unknown', s.unknown)}`;
    }

    // Omnia runs on a laptop or desktop: it is not a server, only a line with the link to its resources
    function isPcHost() {
        return !!(state.host && state.host.counts_as_server === false);
    }

    function renderHostLine() {
        if (!isPcHost()) return '';
        return `<p class="srv-ov-host srv-ov-muted">${esc(t('servers_overview.host_pc', { name: state.host.name || '' }))}
                <button type="button" class="btn" data-on-click="Omnia.serversOverview.details" data-args='["node", "local"]'>${esc(t('servers_overview.host_pc_open'))}</button></p>`;
    }

    function renderEmpty() {
        return `<div class="srv-ov-empty glass-panel">
                <h3>${esc(t('servers_overview.empty.title'))}</h3>
                <p>${esc(t('servers_overview.empty.text'))}</p>
                <button type="button" class="btn primary" data-requires="admin" data-on-click="Omnia.serversOverview.openConnect">${esc(t('servers_overview.empty.connect'))}</button>
            </div>`;
    }

    function part(id) {
        return state.slot ? state.slot.querySelector('#' + id) : null;
    }

    // the cards only: the toolbar keeps its focus and what is being typed
    function renderCards() {
        const box = part('srv-ov-cards');
        if (!box) return;
        if (state.status === 'loading' && !state.servers.length) {
            box.innerHTML = `<p class="srv-ov-muted">${esc(t('servers_overview.loading'))}</p>`;
            return;
        }
        if (state.status === 'error' && !state.servers.length) {
            box.innerHTML = `<p class="srv-ov-error" role="alert">${esc(t('servers_overview.load_error'))}</p>`;
            return;
        }
        // only this machine: nothing connected yet
        const remote = state.servers.filter(s => !(s.source === 'node' && s.id === 'local'));
        const rows = visible();
        const noServers = !state.servers.length && state.status === 'ok';
        const grid = rows.length
            ? `<div class="srv-ov-grid">${rows.map(card).join('')}</div>`
            : (noServers ? '' : `<p class="srv-ov-muted">${esc(t('servers_overview.no_match'))}</p>`);
        box.innerHTML = renderHostLine() + grid + (remote.length || state.status !== 'ok' ? '' : renderEmpty());
    }

    // after each load: the counters, the sites of the filter and the cards
    function renderData() {
        const summary = part('srv-ov-summary');
        if (summary) summary.innerHTML = renderSummary();
        const site = part('srv-ov-site');
        if (site) site.innerHTML = siteOptions();
        // the header is drawn before the answer says what kind of machine this is
        const openLocal = part('srv-ov-open-local');
        if (openLocal && isPcHost()) openLocal.remove();
        renderCards();
    }

    function renderShell() {
        state.slot.innerHTML = `<div class="srv-ov-view">
                <header class="srv-ov-header">
                    <div><h2>${esc(t('servers_overview.title'))}</h2><p class="srv-ov-muted">${esc(t('servers_overview.intro'))}</p></div>
                    <div class="srv-ov-header-actions">
                        <button type="button" class="btn" data-on-click="Omnia.serversOverview.refresh">${esc(t('servers_overview.refresh'))}</button>
                        <button type="button" class="btn" data-requires="admin" data-on-click="Omnia.serversOverview.openConnect">${esc(t('servers_overview.connect'))}</button>
                        ${isPcHost() ? '' : `<button type="button" id="srv-ov-open-local" class="btn primary" data-on-click="Omnia.serversOverview.details" data-args='["node", "local"]'>${esc(t('servers_overview.open_local'))}</button>`}
                    </div>
                </header>
                <div id="srv-ov-summary" class="srv-ov-summary"></div>
                ${renderToolbar()}
                <div id="srv-ov-cards" aria-live="polite"></div>
                <div id="srv-ov-detail-slot"></div>
                <div id="srv-ov-tokens" data-requires="admin"></div>
            </div>`;
        renderData();
    }

    async function load() {
        const seq = ++state.seq;
        const answer = await Omnia.api.get(URL_BASE + (state.pcs ? '?pcs=1' : ''), { withStatus: true }).catch(() => null);
        if (seq !== state.seq) return;
        if (answer && answer.ok && answer.data && Array.isArray(answer.data.servers)) {
            state.servers = answer.data.servers;
            state.summary = answer.data.summary || null;
            state.host = answer.data.host || null;
            state.status = 'ok';
            state.refreshedAt = Date.now();
        } else {
            state.status = 'error';
        }
        renderData();
        if (state.status === 'ok' && Omnia.serverUpdates) Omnia.serverUpdates.refresh(state.servers, renderCards);
    }

    function stop() {
        if (state.timer) clearInterval(state.timer);
        state.timer = null;
    }

    // every 15 s while this page is shown and the tab is visible
    function tick() {
        if (!state.slot || !state.slot.isConnected) return stop();
        if (typeof document !== 'undefined' && document.hidden) return undefined;
        return load();
    }

    async function render(content) {
        if (!content) return;
        stop();
        Object.assign(state, { slot: content, status: 'loading', servers: [], summary: null });
        renderShell();
        state.timer = setInterval(tick, REFRESH_MS);
        await load();
        // the server agent tokens (Admin): once per page, so a label being typed is not redrawn
        if (Omnia.serverAgentTokens) await Omnia.serverAgentTokens.refresh(part('srv-ov-tokens'), renderCards);
    }

    function setFilter(key, value) {
        if (!(key in state.filter) || key === 'q') return;
        state.filter[key] = String(value || '');
        renderCards();
    }

    function setSort(value) {
        if (SORT_KEYS[value]) state.sort = value;
        renderCards();
    }

    function search() {
        const input = part('srv-ov-search');
        state.filter.q = input ? String(input.value || '').trim().slice(0, 100) : '';
        renderCards();
    }

    function togglePcs() {
        const box = state.slot && state.slot.querySelector('#srv-ov-pcs');
        state.pcs = !!(box && box.checked);
        return load();
    }

    function details(source, id) {
        const s = state.servers.find(x => x.source === source && String(x.id) === String(id));
        const slot = state.slot && state.slot.querySelector('#srv-ov-detail-slot');
        if (source === 'node') {
            stop();
            if (typeof window.renderServerMonitorView === 'function') return window.renderServerMonitorView(state.slot, String(id));
            return undefined;
        }
        if (!s || !slot) return undefined;
        if (source === 'agent' && Omnia.endpoint && Omnia.endpoint.agentDetail) return Omnia.endpoint.agentDetail.open(slot, Number(id), s.name);
        if (source === 'ssh' && Omnia.hostInventory && Omnia.hostInventory.detail) return Omnia.hostInventory.detail.open(slot, 'ssh', Number(id), s.name);
        return undefined;
    }

    async function remove(source, id) {
        const s = state.servers.find(x => x.source === source && String(x.id) === String(id));
        if (!s || source !== 'node' || id === 'local' || !isAdmin()) return;
        const ask = t('servers_overview.remove_confirm', { name: s.name || s.id });
        const ok = typeof window.showConfirmDialog === 'function' ? await window.showConfirmDialog(ask) : false;
        if (!ok) return;
        const answer = await Omnia.api.delete(`/api/server/nodes/${encodeURIComponent(String(id))}`, undefined, { withStatus: true }).catch(() => null);
        if (answer && answer.ok) {
            toast(t('servers_overview.removed'), 'success');
        } else {
            const code = answer && answer.data && answer.data.code;
            toast(t(ERROR_KEYS[code] || 'servers_overview.error.generic'), 'error');
        }
        await load();
    }

    /// "How to connect a server": the Endpoint page with "Connect a PC or server".
    function openConnect() {
        stop();
        if (typeof window.loadView === 'function') return window.loadView('endpoint', t('endpoint.title'));
        return undefined;
    }

    function refresh() {
        return load();
    }

    /// From the single-server page back to every server (its polling stops once its page is gone).
    function back() {
        const wrapper = document.querySelector('.server-monitor-wrapper');
        return wrapper && wrapper.parentElement ? render(wrapper.parentElement) : undefined;
    }

    Omnia.serversOverview = { render, load, refresh, back, setFilter, setSort, search, togglePcs, details, remove, openConnect, stop, visible, state };
})(window);
