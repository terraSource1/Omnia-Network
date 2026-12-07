// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: Action log view ("Registro azioni")
// Lists what the automations proposed or did (GET /api/automations/log), newest first, with filters,
// "load more" paging (before_id) and, for admins, confirm/reject/undo through the confirmation dialog.
// Every API value (target, reason, details) may come from scanned devices: it is always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const PAGE_SIZE = 50;
    const STATUSES = ['proposed', 'awaiting_confirmation', 'confirmed', 'rejected', 'done', 'failed', 'undone', 'expired'];

    const state = {
        root: null,
        entries: [],
        nextBeforeId: null,
        activities: [],
        filters: { activity: '', status: '' },
        expanded: new Set(),
        loading: false,
        error: false,
        busyIds: new Set(),
        // Bumped by every reload(): a slower, older response must not overwrite a newer filter
        requestSeq: 0
    };

    const esc = (value) => escapeHTML(value);

    function activityName(id) {
        return tOpt('automation.activity.' + id + '.name') || id;
    }

    function actionName(action) {
        return tOpt('action_log.action.' + action) || action;
    }

    function statusName(status) {
        return tOpt('action_log.status.' + status) || status;
    }

    function formatTime(iso) {
        if (!iso) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return String(iso);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function logUrl(beforeId, limit, useFilters) {
        const params = new URLSearchParams();
        params.set('limit', String(limit));
        if (beforeId) params.set('before_id', String(beforeId));
        if (useFilters && state.filters.activity) params.set('activity', state.filters.activity);
        if (useFilters && state.filters.status) params.set('status', state.filters.status);
        return '/api/automations/log?' + params.toString();
    }

    async function fetchPage(beforeId) {
        const { ok, status, data: body } = await Omnia.api.get(logUrl(beforeId, PAGE_SIZE, true), { withStatus: true });
        if (!ok) throw Object.assign(new Error('HTTP ' + status), { status });
        return {
            entries: Array.isArray(body.entries) ? body.entries : [],
            nextBeforeId: body.next_before_id || null
        };
    }

    async function loadActivities() {
        try {
            const body = await Omnia.api.get('/api/automations', { orNull: true });
            if (!body) return;
            state.activities = (Array.isArray(body.activities) ? body.activities : []).map(a => String(a.id));
        } catch (e) {
            // The filter then offers only "all activities"; the log itself still loads
            state.activities = [];
        }
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderFilters() {
        const activityOptions = state.activities.map(id =>
            `<option value="${esc(id)}" ${state.filters.activity === id ? 'selected' : ''}>${esc(activityName(id))}</option>`
        ).join('');
        const statusOptions = STATUSES.map(s =>
            `<option value="${esc(s)}" ${state.filters.status === s ? 'selected' : ''}>${esc(statusName(s))}</option>`
        ).join('');
        return `
            <div class="action-log-filters">
                <label class="action-log-filter">
                    <span>${t('action_log.filter.activity')}</span>
                    <select data-on-change="OmniaActionLog.setFilter" data-args='["activity","$value"]'>
                        <option value="">${t('action_log.filter.all_activities')}</option>
                        ${activityOptions}
                    </select>
                </label>
                <label class="action-log-filter">
                    <span>${t('action_log.filter.status')}</span>
                    <select data-on-change="OmniaActionLog.setFilter" data-args='["status","$value"]'>
                        <option value="">${t('action_log.filter.all_statuses')}</option>
                        ${statusOptions}
                    </select>
                </label>
                <button type="button" class="btn" data-on-click="OmniaActionLog.reload">${t('action_log.refresh')}</button>
            </div>`;
    }

    // a proposal to register a device the scan found: "Registra" opens the "New hardware" window filled
    // in with what the scan saw (the same window as the scanner's "Inserisci"); Managers and up
    function canRegister(entry) {
        return entry.action === 'register_device' && entry.status === 'proposed'
            && typeof window.canDo === 'function' && window.canDo('management')
            && !!(Omnia.hardwareTriage && typeof Omnia.hardwareTriage.open === 'function');
    }

    function renderButtons(entry) {
        const rowId = Number(entry.id);
        const busy = state.busyIds.has(rowId) ? 'disabled' : '';
        const buttons = [];
        if (canRegister(entry)) {
            buttons.push(`<button type="button" class="btn btn-sm" ${busy} title="${esc(t('action_log.button.register_hint'))}" data-on-click="OmniaActionLog.register" data-args='[${rowId}]'>${t('action_log.button.register')}</button>`);
        }
        if (!isAdmin()) return buttons.join('');
        if (entry.status === 'awaiting_confirmation') {
            buttons.push(`<button type="button" class="btn btn-sm" ${busy} data-on-click="OmniaActionLog.decide" data-args='[${rowId},"confirm"]'>${t('action_log.button.confirm')}</button>`);
            buttons.push(`<button type="button" class="btn btn-sm btn-ghost" ${busy} data-on-click="OmniaActionLog.decide" data-args='[${rowId},"reject"]'>${t('action_log.button.reject')}</button>`);
        }
        // a suggestion (suggest level) can be dismissed: the server moves it to "rejected"
        if (entry.status === 'proposed') {
            buttons.push(`<button type="button" class="btn btn-sm btn-ghost" ${busy} data-on-click="OmniaActionLog.decide" data-args='[${rowId},"dismiss"]'>${t('autopilot_s6.dismiss.button')}</button>`);
        }
        if (entry.undo_available === true) {
            buttons.push(`<button type="button" class="btn btn-sm" ${busy} data-on-click="OmniaActionLog.decide" data-args='[${rowId},"undo"]'>${t('action_log.button.undo')}</button>`);
        }
        return buttons.join('');
    }

    function detailValue(value) {
        if (value === null || value === undefined) return '';
        if (typeof value === 'object') return JSON.stringify(value);
        return String(value);
    }

    function renderDetails(entry) {
        const lines = [];
        const add = (label, value) => {
            if (value === null || value === undefined || value === '') return;
            lines.push(`<div class="action-log-detail-line"><span class="action-log-detail-key">${esc(label)}</span><span class="action-log-detail-value">${esc(value)}</span></div>`);
        };
        const readable = Omnia.actionLog.details;
        add(t('action_log.detail.reason'), readable ? readable.reason(entry.reason) : entry.reason);
        add(t('action_log.detail.level'), tOpt('automation.level.' + entry.level) || tOpt('action_log.level.' + entry.level) || entry.level);
        // a request the agent withdrew is decided by "mcp:<name>": shown as the agent (add() escapes)
        const decidedBy = Omnia.mcp && Omnia.mcp.request ? Omnia.mcp.request.personText(entry.decided_by) : detailValue(entry.decided_by);
        add(t('action_log.detail.decided'), entry.decided_at ? formatTime(entry.decided_at) + ' · ' + decidedBy : '');
        add(t('action_log.detail.undone'), entry.undone_at ? formatTime(entry.undone_at) + ' · ' + detailValue(entry.undone_by) : '');
        // an external AI agent's request (session 19c): who asked and its reason, as the agent's words
        const agent = Omnia.mcp && Omnia.mcp.request && Omnia.mcp.request.isAgentEntry(entry) ? Omnia.mcp.request : null;
        if (agent) lines.push(agent.html(entry));
        const raw = entry.details && typeof entry.details === 'object' ? entry.details : {};
        const details = agent ? agent.detailsWithoutAgent(raw) : raw;
        const special = readable ? readable.render(entry) : '';
        if (special) lines.push(special);
        else Object.keys(details).forEach(key => add(key, detailValue(details[key])));
        if (!lines.length) lines.push(`<div class="action-log-detail-line">${t('action_log.detail.none')}</div>`);
        return lines.join('');
    }

    // an external AI agent (actor "mcp:<name>") is marked as such by mcp_labels.js
    // Omnia's own jobs record the actor "omnia": shown as the product name
    function actorCell(entry) {
        if (entry && entry.actor === 'omnia') return 'Omnia';
        return Omnia.mcp && Omnia.mcp.request ? Omnia.mcp.request.actorHtml(entry) : esc(entry.actor);
    }

    function renderRow(entry) {
        const rowId = Number(entry.id);
        const open = state.expanded.has(rowId);
        const status = String(entry.status || '');
        const statusClass = STATUSES.includes(status) ? status : 'unknown';
        return `
            <tr class="action-log-row" data-entry-id="${rowId}">
                <td><button type="button" class="btn btn-icon btn-ghost btn-sm" aria-expanded="${open ? 'true' : 'false'}" aria-label="${t('action_log.toggle_details')}" data-on-click="OmniaActionLog.toggle" data-args='[${rowId}]'>${open ? '▾' : '▸'}</button></td>
                <td class="action-log-time">${esc(formatTime(entry.created_at))}</td>
                <td>${esc(activityName(String(entry.activity || '')))}</td>
                <td>${esc(actionName(String(entry.action || '')))}</td>
                <td class="action-log-target">${esc(entry.target)}</td>
                <td><span class="action-log-badge action-log-badge-${esc(statusClass)}">${esc(statusName(status))}</span></td>
                <td>${actorCell(entry)}</td>
                <td class="action-log-buttons">${renderButtons(entry)}</td>
            </tr>
            ${open ? `<tr class="action-log-details-row"><td></td><td colspan="7"><div class="action-log-details">${renderDetails(entry)}</div></td></tr>` : ''}`;
    }

    // a Local user (one site) is refused the log of the whole network by the server: a calm line, no retry
    const reachesNetwork = () => !(Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function') || Omnia.access.reachesWholeNetwork();

    function renderBody() {
        if (state.error === 'reserved') {
            return `<div class="action-log-state action-log-reserved">${esc(t('login_i18n.scope_denied_toast'))}</div>`;
        }
        if (state.error) {
            return `<div class="action-log-state action-log-error" role="alert">
                <p>${t('action_log.error.load')}</p>
                <button type="button" class="btn" data-on-click="OmniaActionLog.reload">${t('action_log.retry')}</button>
            </div>`;
        }
        if (!state.entries.length) {
            if (state.loading) return `<div class="action-log-state">${t('loading')}</div>`;
            const filtered = state.filters.activity || state.filters.status;
            return `<div class="action-log-state">${filtered ? t('action_log.empty_filtered') : t('action_log.empty')}</div>`;
        }
        const more = state.nextBeforeId
            ? `<div class="action-log-more"><button type="button" class="btn" ${state.loading ? 'disabled' : ''} data-on-click="OmniaActionLog.loadMore">${t('action_log.load_more')}</button></div>`
            : '';
        return `
            <div class="action-log-table-wrap">
                <table class="action-log-table">
                    <thead><tr>
                        <th></th>
                        <th>${t('action_log.column.time')}</th>
                        <th>${t('action_log.column.activity')}</th>
                        <th>${t('action_log.column.action')}</th>
                        <th>${t('action_log.column.target')}</th>
                        <th>${t('action_log.column.status')}</th>
                        <th>${t('action_log.column.actor')}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${state.entries.map(renderRow).join('')}</tbody>
                </table>
            </div>
            ${more}`;
    }

    function render() {
        const root = state.root;
        if (!root || !root.isConnected) return;
        root.innerHTML = `
            <div class="action-log-view">
                <div class="action-log-header">
                    <h2>${t('action_log.title')}</h2>
                    <p class="action-log-subtitle">${t('action_log.subtitle')}</p>
                </div>
                ${state.error === 'reserved' ? '' : renderFilters()}
                <div class="action-log-body">${renderBody()}</div>
            </div>`;
        if (Omnia.sectorSuggest) Omnia.sectorSuggest.fill(root);
    }

    // --- actions -------------------------------------------------------------------------------

    async function reload() {
        const seq = ++state.requestSeq;
        state.loading = true;
        state.error = false;
        state.entries = [];
        state.nextBeforeId = null;
        state.expanded.clear();
        render();
        let page = null;
        let failed = false;
        try {
            page = await fetchPage(null);
        } catch (e) {
            failed = e && e.status === 403 ? 'reserved' : true;
            if (seq === state.requestSeq && failed === true) console.error('Action log: loading failed', e);
        }
        if (seq !== state.requestSeq) return;
        if (failed) {
            state.error = failed;
        } else {
            state.entries = page.entries;
            state.nextBeforeId = page.nextBeforeId;
        }
        state.loading = false;
        render();
    }

    async function loadMore() {
        if (state.loading || !state.nextBeforeId) return;
        const seq = state.requestSeq;
        state.loading = true;
        render();
        try {
            const page = await fetchPage(state.nextBeforeId);
            if (seq !== state.requestSeq) return;
            const known = new Set(state.entries.map(e => Number(e.id)));
            state.entries = state.entries.concat(page.entries.filter(e => !known.has(Number(e.id))));
            state.nextBeforeId = page.nextBeforeId;
        } catch (e) {
            if (seq !== state.requestSeq) return;
            console.error('Action log: loading more failed', e);
            showToast(t('action_log.error.load'), 'error');
        }
        state.loading = false;
        render();
    }

    function setFilter(name, value) {
        if (!Object.prototype.hasOwnProperty.call(state.filters, name)) return;
        state.filters = { ...state.filters, [name]: String(value || '') };
        reload();
    }

    function toggle(id) {
        const key = Number(id);
        if (state.expanded.has(key)) state.expanded.delete(key);
        else state.expanded.add(key);
        render();
    }

    // Re-reads one entry without filters: after a decision it may no longer match a status filter,
    // but it stays in the list so the admin sees the outcome
    async function reloadRow(id) {
        try {
            const body = await Omnia.api.get(logUrl(id + 1, 1, false), { orNull: true });
            if (!body) return;
            const fresh = Array.isArray(body.entries) ? body.entries.find(e => Number(e.id) === id) : null;
            if (fresh) state.entries = state.entries.map(e => (Number(e.id) === id ? fresh : e));
        } catch (e) {
            console.error('Action log: reloading entry failed', e);
        }
    }

    // texts: action_log.dialog.<kind>.*, action_log.button.<kind>, action_log.toast.<kind>; "dismiss"
    // (Ignore a proposed entry) has its own under autopilot_s6.dismiss and calls the reject endpoint
    const DIALOG = {
        confirm: { variant: 'primary', icon: '✅', verb: 'confirm' },
        reject: { variant: 'warning', icon: '✋', verb: 'reject' },
        undo: { variant: 'warning', icon: '↩️', verb: 'undo' },
        dismiss: { variant: 'warning', icon: '🔕', verb: 'reject' }
    };

    function dialogTexts(kind) {
        if (kind === 'dismiss') {
            return { title: 'autopilot_s6.dismiss.title', message: 'autopilot_s6.dismiss.message', button: 'autopilot_s6.dismiss.button', toast: 'autopilot_s6.dismiss.toast' };
        }
        return { title: 'action_log.dialog.' + kind + '.title', message: 'action_log.dialog.' + kind + '.message', button: 'action_log.button.' + kind, toast: 'action_log.toast.' + kind };
    }

    async function decide(id, kind) {
        const entryId = Number(id);
        if (!DIALOG[kind] || !Number.isInteger(entryId) || state.busyIds.has(entryId)) return;
        const entry = state.entries.find(e => Number(e.id) === entryId);
        if (!entry) return;
        const texts = dialogTexts(kind);
        const ok = await window.showConfirmDialog({
            title: t(texts.title),
            message: t(texts.message, {
                action: actionName(String(entry.action || '')),
                target: entry.target || activityName(String(entry.activity || ''))
            }),
            confirmText: t(texts.button),
            variant: DIALOG[kind].variant,
            icon: DIALOG[kind].icon,
            // escaped by mcp_labels.js: the agent's name and reason stay its own words
            detailsHtml: Omnia.mcp && Omnia.mcp.request ? Omnia.mcp.request.html(entry) : ''
        });
        if (!ok) return;
        state.busyIds.add(entryId);
        render();
        try {
            const { ok, status } = await Omnia.api.post('/api/automations/log/' + entryId + '/' + DIALOG[kind].verb, undefined, { withStatus: true });
            if (ok) {
                showToast(t(texts.toast), 'success');
            } else if (status === 409) {
                showToast(t('action_log.error.conflict'), 'warning', 5000);
            } else if (status === 404) {
                showToast(t('action_log.error.not_found'), 'error', 5000);
            } else if (status !== 403) {
                // 403 is already explained once for every request in api_client.js
                showToast(t('action_log.error.action_failed'), 'error', 5000);
            }
        } catch (e) {
            console.error('Action log: ' + kind + ' failed', e);
            showToast(t('action_log.error.action_failed'), 'error', 5000);
        }
        await reloadRow(entryId);
        state.busyIds.delete(entryId);
        render();
    }

    async function renderActionLogView(container) {
        state.root = container;
        state.filters = { activity: '', status: '' };
        state.loading = true;
        state.error = false;
        state.entries = [];
        if (!reachesNetwork()) {
            state.loading = false;
            state.error = 'reserved';
            render();
            return;
        }
        render();
        await loadActivities();
        await reload();
    }

    // "Registra": the "New hardware" window with the address, MAC, name and maker the scan saw. The
    // proposal stays in the list until the automation sees the device registered; the list is read
    // again once the window has sorted a device.
    function register(id) {
        const entry = state.entries.find(e => Number(e.id) === Number(id));
        if (!entry || !canRegister(entry)) return;
        const d = entry.details && typeof entry.details === 'object' ? entry.details : {};
        const text = value => (value === null || value === undefined ? '' : String(value));
        Omnia.hardwareTriage.open({ ip: text(d.ip), mac: text(d.mac), hostname: text(d.hostname), vendor: text(d.vendor) });
    }

    if (typeof window.addEventListener === 'function') {
        window.addEventListener('omnia:hardware-assigned', () => {
            if (state.root && state.root.isConnected) reload();
        });
    }

    window.OmniaActionLog = { reload, loadMore, setFilter, toggle, decide, register };
    window.renderActionLogView = renderActionLogView;
})();
