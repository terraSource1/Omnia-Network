// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: the Omnia agents installed on PCs (part of views/endpoint_view.js).
// GET /api/endpoint/agents (list + settings, per agent connection/os_family/agent_version/posture_worst),
// GET /api/endpoint/signing-key, GET /api/endpoint/scan-hits. "Details" opens views/endpoint_agent_detail.js.
// Admin only (the server enforces it too): PUT /api/endpoint/settings, POST
// /api/endpoint/agents/enrolment-codes (the one-time code is shown once), POST .../:id/revoke,
// DELETE .../:id. Hostnames, versions and paths come from the PCs (attacker data): all escaped.
// The table itself (one row per live agent, its earlier agents folded under it, the retired ones
// closed apart, what each action does) is drawn by views/endpoint_agent_list.js; its buttons call
// this module: POST .../:id/uninstall ({"cancel": bool}, the same confirmation as in Details) too.
// While the page is shown the list reloads itself every 20 s (only the table, in the background,
// never while the tab is hidden or an action runs); the timer stops once the page is left.
// "Connect a PC or server" (one command per device) lives in views/endpoint_connect.js; the manual
// enrolment below it (macOS, private CA) is folded away as the advanced way.
// Session 4m (tab "PC e server" of views/endpoint_view.js): one primary button "Connect a PC or
// server" opens that part; filter chips (all, connected, offline, with warnings: the numbers at the
// top of the page set them too) and the "Accept Omnia agents" switch sit above the list; the
// suspicious files and the public key are closed parts under it. After each load the page counters
// are told (Omnia.endpoint.page.changed).
// Agent groups (views/endpoint_groups.js): the group filter sits by the status chips, the "Groups"
// panel under the list gets the groups loaded with GET /api/endpoint/groups.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/';
    const HIT_COLUMNS = ['endpoint.hits.col.host', 'endpoint.hits.col.path', 'endpoint.hits.col.rule', 'endpoint.hits.col.sha256', 'endpoint.hits.col.when'];
    const REFRESH_MS = 20000;
    // literal key tables (the unused-key check reads keys as written)
    const FILTER_KEYS = { all: 'endpoint.filter.all', online: 'endpoint.summary.online', offline: 'endpoint.summary.offline', alert: 'endpoint.summary.alerts' };

    const state = {
        slot: null, detailSlot: null, data: null, key: null, hits: [], status: 'loading', busy: false, code: null,
        openHosts: new Set(), showRetired: false, timer: null, seq: 0, filter: 'all', connectOpen: false,
        groupsData: null, groupFilter: 'all'
    };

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
        return new Date(n * 1000).toLocaleString();
    }

    function notifyPage() {
        if (Omnia.endpoint.page && typeof Omnia.endpoint.page.changed === 'function') Omnia.endpoint.page.changed();
    }

    function renderSettings(s) {
        const env = s.env_enabled ? '' : `<p class="endpoint-warning" role="alert">${esc(t('endpoint.settings.env_off'))}</p>`;
        const stateText = s.active ? t('endpoint.settings.active') : t('endpoint.settings.inactive');
        const locked = isAdmin() ? '' : `<p class="endpoint-muted">🔒 ${esc(t('endpoint.settings.admin_only'))}</p>`;
        return `${env}<p class="endpoint-state-line"><strong>${esc(stateText)}</strong></p>${locked}`;
    }

    /// The group filter: all, no group, or one group id (the groups loaded with the agents).
    function groupOptions() {
        const groups = state.groupsData && Array.isArray(state.groupsData.groups) ? state.groupsData.groups : [];
        return [['all', t('endpoint.groups.filter_all')], ['none', t('endpoint.groups.none')]].concat(groups.map(g => [String(g.id), g.name]));
    }

    function renderGroupFilter() {
        const options = groupOptions().map(([value, label]) => `<option value="${esc(value)}"${state.groupFilter === value ? ' selected' : ''}>${esc(label)}</option>`).join('');
        return `<label class="endpoint-group-filter">${esc(t('endpoint.groups.filter_label'))}
            <select id="endpoint-agents-group-filter" data-on-change="Omnia.endpoint.agents.setGroupFilter" data-args="${esc(JSON.stringify(['$value']))}">${options}</select></label>`;
    }

    function renderChips() {
        return Object.entries(FILTER_KEYS).map(([f, key]) => `<button type="button" class="endpoint-chip" aria-pressed="${state.filter === f ? 'true' : 'false'}"
            data-on-click="Omnia.endpoint.agents.setFilter" data-args="${esc(JSON.stringify([f]))}">${esc(t(key))}</button>`).join('');
    }

    /// The bar above the list: the one primary button, the filter, the "accept agents" switch.
    function renderToolbar(s) {
        const admin = isAdmin();
        const open = connectOpen();
        const connect = admin
            ? `<button type="button" class="btn btn-primary" id="endpoint-connect-toggle" aria-expanded="${open ? 'true' : 'false'}" aria-controls="endpoint-connect-area"
                data-on-click="Omnia.endpoint.agents.toggleConnect">${esc(t('endpoint.connect.title'))}</button>` : '';
        const toggle = admin
            ? `<label class="endpoint-toggle"><input type="checkbox" id="endpoint-agents-enabled" ${s.enabled ? 'checked' : ''} ${state.busy ? 'disabled' : ''}
                 data-on-change="Omnia.endpoint.agents.toggle"> ${esc(t('endpoint.settings.enabled'))}</label>` : '';
        return `<div class="endpoint-toolbar">${connect}
            <div class="endpoint-chips" id="endpoint-agents-chips" role="group" aria-label="${esc(t('endpoint.filter.label'))}">${renderChips()}</div>
            ${renderGroupFilter()}
            <span class="endpoint-spacer"></span>${toggle}</div>`;
    }

    /// The connect part is open when asked, or while a code waits or a PC just connected.
    function connectOpen() {
        const c = Omnia.endpoint.connect && Omnia.endpoint.connect.state;
        return state.connectOpen || !!(c && c.phase && c.phase !== 'idle');
    }

    function renderKey() {
        if (!state.key) return '';
        return `<details class="endpoint-fold"><summary>${esc(t('endpoint.key.show'))}</summary>
            <p class="endpoint-muted">${esc(t('endpoint.key.label'))} <code>${esc(state.key.key_id)}</code></p>
            <code class="endpoint-code">${esc(state.key.public_key)}</code></details>`;
    }

    /// Optional private-CA variant: Omnia behind a proxy whose leaf certificate changes often.
    function caVariant(command) {
        return `<p class="endpoint-muted">${esc(t('endpoint.enrol.ca_note'))}</p>
            <p><code class="endpoint-code">${command}</code></p>`;
    }

    /// What to run on the device; the code goes through the environment, never the agent's command line.
    function enrolCommands(code) {
        const key = esc(state.key ? state.key.public_key : '');
        const server = esc(window.location.origin);
        if (code.os !== 'linux' && code.os !== 'macos') {
            const install = `.\\install_agent.ps1 -Server ${server} -PublicKey ${key} -Sha256 &lt;sha256&gt;`;
            return `<p class="endpoint-muted">${esc(t('endpoint.enrol.command'))}</p>
                <p><code class="endpoint-code">$env:OMNIA_ENROL_CODE = '${esc(code.code)}'</code></p>
                <p><code class="endpoint-code">${install} -CertSha256 &lt;sha256&gt;</code></p>
                ${caVariant(`${install} -CaFile caddy-root.crt`)}`;
        }
        const start = code.os === 'linux'
            ? 'sudo systemctl enable --now omnia-agent'
            : 'sudo launchctl bootstrap system /Library/LaunchDaemons/org.omnia-network.agent.plist';
        const enrol = `sudo --preserve-env=OMNIA_ENROL_CODE omnia-agent enrol --server ${server} --public-key ${key}`;
        return `<p class="endpoint-muted">${esc(t('endpoint.enrol.command_unix'))}</p>
            <p><code class="endpoint-code">export OMNIA_ENROL_CODE='${esc(code.code)}'</code></p>
            <p><code class="endpoint-code">${enrol} --cert-sha256 &lt;sha256&gt;</code></p>
            ${caVariant(`${enrol} --ca-file &lt;file&gt;`)}
            <p><code class="endpoint-code">${esc(start)}</code></p>
            <p class="endpoint-muted">${esc(t('endpoint.enrol.docs'))}</p>`;
    }

    /// The one-time code is shown outside the folded "Other ways" part, so it stays in sight
    /// (it is shown only once), with a button that copies it.
    function renderCode(code) {
        return `<div class="endpoint-code-box" role="status">
                   <p>${esc(t('endpoint.enrol.code_once'))}</p>
                   <p><code id="endpoint-enrol-code" class="endpoint-code">${esc(code.code)}</code>
                   <button type="button" class="btn" data-on-click="Omnia.endpoint.agents.copyCode">${esc(t('endpoint.connect.copy'))}</button></p>
                   <p class="endpoint-muted">${esc(t('endpoint.enrol.expires', { when: when(code.expires_at) }))}</p>
                   ${enrolCommands(code)}
               </div>`;
    }

    function renderEnrol() {
        if (!isAdmin()) return '';
        const busy = state.busy ? 'disabled' : '';
        const code = state.code ? renderCode(state.code) : '';
        return `${code}<details class="endpoint-connect-manual"><summary>${esc(t('endpoint.connect.advanced'))}</summary>
            <p class="endpoint-muted">${esc(t('endpoint.connect.advanced_note'))}</p>
            <div class="endpoint-enrol">
                <label>${esc(t('endpoint.enrol.os'))}
                    <select id="endpoint-enrol-os" ${busy}>
                        <option value="windows">Windows</option>
                        <option value="linux">Linux</option>
                        <option value="macos">macOS</option>
                    </select>
                </label>
                <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.agents.createCode">${esc(t('endpoint.enrol.create'))}</button>
            </div>${Omnia.monitoringNotice ? Omnia.monitoringNotice.shortHtml() : ''}</details>`;
    }

    function renderHits() {
        if (!state.hits.length) return `<p class="endpoint-muted">${esc(t('endpoint.hits.empty'))}</p>`;
        const head = HIT_COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.hits.map(h => `<tr><td>${esc(h.hostname)}</td><td class="endpoint-path">${esc(h.path)}</td>
            <td>${esc(h.rule_id)}</td><td><code>${esc(String(h.sha256 || '').slice(0, 16))}…</code></td><td>${esc(when(h.detected_at || h.received_at))}</td></tr>`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    /// Closed under the list; open by itself when the "with warnings" filter is chosen and files exist.
    function renderHitsPart() {
        const open = state.filter === 'alert' && state.hits.length ? ' open' : '';
        return `<details class="endpoint-fold" id="endpoint-hits-part"${open}>
            <summary${state.hits.length ? ' class="endpoint-bad"' : ''}>${esc(t('endpoint.hits.title'))} (${esc(state.hits.length)})</summary>
            <p class="endpoint-muted">${esc(t('endpoint.hits.note'))}</p>${renderHits()}</details>`;
    }

    function renderList() {
        const list = Omnia.endpoint.agentList;
        if (!list || !state.data) return '';
        const all = state.data.agents || [];
        const summary = Omnia.endpoint.summary;
        const alerts = summary ? summary.alertIds(all, state.hits) : new Set();
        return list.html(all, { admin: isAdmin(), busy: state.busy, openHosts: state.openHosts, showRetired: state.showRetired, filter: state.filter, alerts, groupFilter: state.groupFilter });
    }

    /// Redraws only the agents table (an open enrolment, the connect panel and the details stay).
    function redrawList() {
        const box = state.slot && state.slot.querySelector('#endpoint-agents-list');
        if (box) box.innerHTML = renderList();
        else render();
    }

    function render() {
        if (!state.slot) return;
        let body;
        if (state.status === 'loading') body = `<p>${esc(t('loading'))}</p>`;
        else if (state.status === 'forbidden') body = `<p class="endpoint-muted">🔒 ${esc(t('endpoint.admin_only_view'))}</p>`;
        else if (state.status !== 'ok' || !state.data) body = `<p class="endpoint-bad" role="alert">${esc(t('endpoint.load_error'))}</p>`;
        else {
            const s = state.data.settings || {};
            body = `${renderToolbar(s)}${renderSettings(s)}
                <div id="endpoint-connect-area" class="endpoint-connect-area"${connectOpen() ? '' : ' hidden'}><div id="endpoint-connect-slot"></div>${renderEnrol()}</div>
                <div id="endpoint-agents-list" aria-live="off">${renderList()}</div>
                <div id="endpoint-groups-slot"></div>
                ${renderHitsPart()}${renderKey()}`;
        }
        state.slot.innerHTML = `
            <section class="glass-panel endpoint-section">
                <div class="endpoint-section-head">
                    <h3>🛡️ ${esc(t('endpoint.agents.heading'))}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.agents.load">${esc(t('endpoint.refresh'))}</button>
                </div>
                <p class="endpoint-muted">${esc(t('endpoint.agents.intro'))}</p>
                <div aria-live="polite">${body}</div>
            </section>`;
        // "Connect a PC or server" (views/endpoint_connect.js) keeps its own state and redraws here
        if (Omnia.endpoint.connect) Omnia.endpoint.connect.attach(state.slot.querySelector('#endpoint-connect-slot'), state.data);
        if (Omnia.endpoint.groups) Omnia.endpoint.groups.attach(state.slot.querySelector('#endpoint-groups-slot'), state.groupsData);
    }

    async function load() {
        const seq = ++state.seq;
        const [list, key, hits, groups] = await Promise.all([
            Omnia.api.get(BASE + 'agents', { withStatus: true }).catch(() => null),
            Omnia.api.get(BASE + 'signing-key', { withStatus: true }).catch(() => null),
            Omnia.api.get(BASE + 'scan-hits', { withStatus: true }).catch(() => null),
            Omnia.api.get(BASE + 'groups', { withStatus: true }).catch(() => null)
        ]);
        if (seq !== state.seq) return; // a newer load answered first
        state.status = list && list.ok ? 'ok' : list && list.status === 403 ? 'forbidden' : 'error';
        state.data = list && list.ok ? list.data : null;
        state.groupsData = groups && groups.ok ? groups.data : null;
        if (!groupOptions().some(([value]) => value === state.groupFilter)) state.groupFilter = 'all';
        state.key = key && key.ok ? key.data : null;
        state.hits = hits && hits.ok && Array.isArray(hits.data.hits) ? hits.data.hits : [];
        render();
        notifyPage();
    }

    async function run(task, failKey) {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        render();
        try {
            await task();
        } catch (e) {
            console.debug('Endpoint agents: request failed', e);
            if (!e || e.status !== 403) toast(t(failKey), 'error');
        }
        state.busy = false;
        await load();
    }

    function toggle() {
        const box = state.slot && state.slot.querySelector('#endpoint-agents-enabled');
        const enabled = !!(box && box.checked);
        return run(async () => {
            await Omnia.api.put(BASE + 'settings', { enabled });
            toast(t('endpoint.settings.saved'), 'success');
        }, 'endpoint.settings.save_error');
    }

    async function createCode() {
        const select = state.slot && state.slot.querySelector('#endpoint-enrol-os');
        const os = select ? select.value : 'windows';
        // the employee-monitoring notice comes before any install command (session 20a)
        if (Omnia.monitoringNotice && !(await Omnia.monitoringNotice.ensure('endpoint'))) return;
        return run(async () => {
            state.code = await Omnia.api.post(BASE + 'agents/enrolment-codes', { os });
        }, 'endpoint.enrol.error');
    }

    /// Copies the one-time enrolment code to the clipboard (the code stays in state until the page is left).
    async function copyCode() {
        const code = state.code && state.code.code;
        if (!code) return;
        try {
            await navigator.clipboard.writeText(String(code));
            toast(t('endpoint.enrol.code_copied'), 'success');
        } catch (e) {
            // plain http on a LAN has no clipboard API: select the code, Ctrl+C copies it
            const shown = document.getElementById('endpoint-enrol-code');
            if (shown && typeof window.getSelection === 'function') window.getSelection().selectAllChildren(shown);
            toast(t('endpoint.enrol.copy_failed'), 'warning');
        }
    }

    async function revoke(id) {
        if (!(await window.showConfirmDialog({ title: t('endpoint.agent.revoke_title'), message: t('endpoint.agent.revoke_confirm'), variant: 'danger', confirmText: t('endpoint.agent.revoke') }))) return;
        return run(async () => {
            await Omnia.api.post(`${BASE}agents/${Number(id)}/revoke`, {});
            toast(t('endpoint.agent.revoked_done'), 'success');
        }, 'endpoint.agent.action_error');
    }

    async function remove(id) {
        if (!(await window.showConfirmDialog({ message: t('endpoint.agent.delete_confirm'), variant: 'danger' }))) return;
        return run(async () => {
            await Omnia.api.delete(`${BASE}agents/${Number(id)}`);
            toast(t('endpoint.agent.deleted_done'), 'success');
        }, 'endpoint.agent.action_error');
    }

    /// Uninstall at next contact from the row: the same confirmation and request as in Details
    /// (views/agent_config_view.js); the server refuses it for a revoked agent and for non-Admins.
    async function uninstall(id) {
        if (!(await window.showConfirmDialog({ title: t('agent_config.uninstall.confirm_title'), message: t('agent_config.uninstall.confirm'), variant: 'danger', confirmText: t('agent_config.uninstall.button') }))) return;
        return run(async () => {
            await Omnia.api.post(`${BASE}agents/${Number(id)}/uninstall`, { cancel: false });
            toast(t('agent_config.uninstall.done'), 'success');
        }, 'endpoint.agent.action_error');
    }

    function cancelUninstall(id) {
        return run(async () => {
            await Omnia.api.post(`${BASE}agents/${Number(id)}/uninstall`, { cancel: true });
            toast(t('agent_config.uninstall.cancelled'), 'success');
        }, 'endpoint.agent.action_error');
    }

    /// Shows or hides the earlier (revoked) agents folded under a live agent's row.
    function toggleHost(id) {
        const n = Number(id);
        if (!Number.isInteger(n) || n <= 0) return;
        if (state.openHosts.has(n)) state.openHosts.delete(n);
        else state.openHosts.add(n);
        redrawList();
    }

    function toggleRetired() {
        state.showRetired = !state.showRetired;
        redrawList();
    }

    /// The list filter: from the chips or from a number at the top of the page.
    function setFilter(filter) {
        state.filter = Object.prototype.hasOwnProperty.call(FILTER_KEYS, filter) ? filter : 'all';
        const chips = state.slot && state.slot.querySelector('#endpoint-agents-chips');
        if (chips) chips.innerHTML = renderChips();
        const hits = state.slot && state.slot.querySelector('#endpoint-hits-part');
        if (hits && state.filter === 'alert' && state.hits.length) hits.open = true;
        redrawList();
    }

    /// The group filter: "all", "none" or a group id (from the select).
    function setGroupFilter(value) {
        state.groupFilter = groupOptions().some(([option]) => option === String(value)) ? String(value) : 'all';
        redrawList();
    }

    function toggleConnect() {
        state.connectOpen = !connectOpen();
        render();
        const area = state.slot && state.slot.querySelector('#endpoint-connect-area');
        if (state.connectOpen && area && area.scrollIntoView) area.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    function stopRefresh() {
        if (state.timer) window.clearInterval(state.timer);
        state.timer = null;
    }

    /// Background reload of the agents only: a new agent's first data shows without a manual reload.
    async function refresh() {
        const seq = state.seq; // a full load started meanwhile wins
        const res = await Omnia.api.get(BASE + 'agents', { withStatus: true, background: true }).catch(() => null);
        if (seq !== state.seq || !res || !res.ok || !res.data || state.busy || state.status !== 'ok') return;
        state.data = res.data;
        redrawList();
        notifyPage();
    }

    function tick() {
        if (!state.slot || !state.slot.isConnected) return stopRefresh();
        if (typeof document !== 'undefined' && document.hidden) return undefined;
        if (state.busy || state.status !== 'ok') return undefined;
        return refresh();
    }

    /// Opens the Endpoint view at the agents list (link from the hardware inventory).
    async function openList() {
        if (typeof window.loadView !== 'function') return;
        await window.loadView('endpoint', t('endpoint.title'));
        if (Omnia.endpoint.page) Omnia.endpoint.page.showTab('agents');
        if (state.slot && state.slot.scrollIntoView) state.slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function details(id) {
        const agent = state.data && (state.data.agents || []).find(a => Number(a.id) === Number(id));
        const duplicates = Omnia.endpoint.agentList ? Omnia.endpoint.agentList.duplicateIds(agent || {}) : [];
        if (agent && Omnia.endpoint.agentDetail) Omnia.endpoint.agentDetail.open(state.detailSlot, agent.id, agent.hostname, duplicates);
    }

    function mount(slot) {
        // the list re-renders its own part only, so an open detail panel stays
        slot.innerHTML = '<div></div><div></div>';
        state.slot = slot.firstElementChild;
        state.detailSlot = slot.lastElementChild;
        state.status = 'loading';
        state.code = null;
        state.openHosts = new Set();
        state.showRetired = false;
        state.filter = 'all';
        state.groupFilter = 'all';
        state.groupsData = null;
        state.connectOpen = false;
        if (Omnia.endpoint.groups) Omnia.endpoint.groups.reset();
        stopRefresh();
        state.timer = window.setInterval(tick, REFRESH_MS);
        render();
        load();
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.agents = {
        mount, load, refresh, toggle, toggleHost, toggleRetired, toggleConnect, setFilter, setGroupFilter, openList, createCode, copyCode, revoke, remove, uninstall,
        cancelUninstall, details, state
    };
})(window);
