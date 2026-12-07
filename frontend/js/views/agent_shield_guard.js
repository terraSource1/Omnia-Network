// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: guard requests ("may I run tool X?"). The approvals tab lists the pending requests of
// every agent (GET guard/requests?status=pending); the detail tab lists every request of one agent
// (GET guard/requests?status=all&agent_id=N). Approve / reject: POST guard/requests/:id/approve|reject.
// A pending request expires after 15 minutes (then it is denied). Tool, action, target, args and flags
// come from the sandboxed agent: escaped and cut. A request flagged by the injection rules asks for
// confirmation before it is approved.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const TARGET_MAX = 160;
    const ARGS_MAX = 240;
    const AGENT_ROWS = 50;

    const state = {
        tabSlot: null, pending: [], pendingError: false, pendingLoaded: false,
        agentSlot: null, agentId: null, agentRows: [], agentError: false, busy: false
    };

    const ui = () => Omnia.agentShield.ui;
    const L = () => Omnia.agentShield.labels;
    const esc = value => ui().esc(value);
    const view = () => Omnia.agentShield.view;
    
    function argsOf(r) {
        if (r.args !== undefined) return r.args;
        if (typeof r.args_json === 'string') {
            try { return JSON.parse(r.args_json); } catch (e) { return r.args_json; }
        }
        return null;
    }

    function argsText(r) {
        const value = argsOf(r);
        if (value === null || value === undefined) return '';
        if (typeof value === 'object' && !Array.isArray(value) && !Object.keys(value).length) return '';
        return ui().cut(value, ARGS_MAX);
    }

    function decisionBadge(r) {
        const d = String(r.decision || '');
        const css = { allow: 'as-int-ok', deny: 'as-int-failed', pending: 'as-risk-medium', suggested: 'as-risk-unknown', expired: 'as-risk-unknown' }[d] || 'as-risk-unknown';
        return ui().badge(ui().label(L().DECISION, d), css);
    }

    function reasonText(r) {
        const reason = String(r.reason || '');
        if (!reason) return '';
        return L().GUARD_REASON[reason] ? t(L().GUARD_REASON[reason]) : ui().cut(reason, 120);
    }

    function decideButtons(r) {
        if (String(r.decision) !== 'pending') return '';
        const id = Number(r.id);
        return `<button type="button" class="btn btn-primary as-btn-small" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.agentShield.guard.approve" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.approve'))}</button>
            <button type="button" class="btn as-btn-small as-btn-danger" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.agentShield.guard.reject" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.reject'))}</button>`;
    }

    function requestRow(r, withAgent) {
        const argsShown = argsText(r);
        const target = String(r.target || '');
        const agentCell = withAgent ? `<td>${esc(r.agent_name || view().agentName(r.agent_id))}</td>` : '';
        const expires = String(r.decision) === 'pending' && r.expires_at
            ? `<div class="as-muted">${esc(t('agent_shield.guard.expires', { date: ui().when(r.expires_at) }))}</div>` : '';
        const decided = r.decided_by ? `<div class="as-muted">${esc(t('agent_shield.guard.decided_by', { user: String(r.decided_by) }))}</div>` : '';
        return `<tr>
            ${agentCell}
            <td><code>${esc(ui().cut(String(r.tool || ''), 128))}</code>${r.action ? `<div class="as-muted">${esc(ui().cut(String(r.action), 128))}</div>` : ''}</td>
            <td>${target ? `<code class="as-wrap" title="${esc(ui().cut(target, 512))}">${esc(ui().cut(target, TARGET_MAX))}</code>` : ''}</td>
            <td>${argsShown ? `<code class="as-wrap">${esc(argsShown)}</code>` : ''}</td>
            <td>${ui().flagsList(r.flags)}</td>
            <td>${esc(ui().when(r.created_at))}${expires}</td>
            <td>${decisionBadge(r)}<div class="as-muted">${esc(reasonText(r))}</div>${decided}</td>
            <td class="as-actions">${decideButtons(r)}</td>
        </tr>`;
    }

    function tableHtml(rows, withAgent) {
        const cols = ['agent_shield.col.tool', 'agent_shield.col.target', 'agent_shield.col.args', 'agent_shield.col.flags',
            'agent_shield.col.requested', 'agent_shield.col.decision', 'agent_shield.col.actions'];
        if (withAgent) cols.unshift('agent_shield.col.agent');
        const head = cols.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const body = rows.map(r => requestRow(r, withAgent)).join('');
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
    }

    // --- approvals tab ---------------------------------------------------------------------------

    function pendingHtml() {
        if (state.pendingError) return `<p class="as-banner as-banner-warn" role="alert">${esc(t('agent_shield.guard.load_error'))}</p>`;
        if (!state.pendingLoaded) return `<p class="as-muted">${esc(t('loading'))}</p>`;
        if (!state.pending.length) return `<p class="as-muted">${esc(t('agent_shield.guard.none_pending'))}</p>`;
        return tableHtml(state.pending, true);
    }

    function renderTab() {
        if (!state.tabSlot) return;
        state.tabSlot.innerHTML = `
            <p class="as-muted">${esc(t('agent_shield.guard.help'))}</p>
            <div id="as-g-pending" aria-live="polite">${pendingHtml()}</div>`;
    }

    async function loadPending() {
        try {
            state.pending = ui().listOf(await Omnia.api.get(`/api/agent-shield/guard/requests?status=pending`), 'requests');
            state.pendingError = false;
            view().setPending(state.pending.length);
        } catch (e) {
            console.debug('Agent Shield pending requests not loaded', e);
            state.pendingError = true;
        }
        state.pendingLoaded = true;
    }

    async function mount(slot) {
        state.tabSlot = slot;
        state.pendingLoaded = false;
        renderTab();
        await loadPending();
        if (state.tabSlot === slot) renderTab();
    }

    async function refresh() {
        await loadPending();
        const el = state.tabSlot && state.tabSlot.querySelector('#as-g-pending');
        if (el) el.innerHTML = pendingHtml();
    }

    // --- one agent's requests (detail tab) --------------------------------------------------------

    function agentHtml() {
        if (state.agentError) return `<p class="as-muted">${esc(t('agent_shield.guard.load_error'))}</p>`;
        if (!state.agentRows.length) return `<p class="as-muted">${esc(t('agent_shield.guard.none'))}</p>`;
        return tableHtml(state.agentRows.slice(0, AGENT_ROWS), false);
    }

    function renderAgentList() {
        const el = state.agentSlot && state.agentSlot.querySelector('#as-g-agent');
        if (el) el.innerHTML = agentHtml();
    }

    async function loadAgent() {
        if (state.agentId === null) return;
        try {
            const rows = ui().listOf(await Omnia.api.get(`/api/agent-shield/guard/requests?status=all&agent_id=${Number(state.agentId)}`), 'requests');
            state.agentRows = rows.slice().sort((x, y) => Number(y.id) - Number(x.id));
            state.agentError = false;
        } catch (e) {
            console.debug('Agent Shield agent requests not loaded', e);
            state.agentError = true;
        }
    }

    async function mountAgent(slot, agentId) {
        if (!slot) return;
        state.agentSlot = slot;
        if (state.agentId !== Number(agentId)) state.agentRows = [];
        state.agentId = Number(agentId);
        slot.innerHTML = `<div class="glass-panel as-panel">
            <h3>${esc(t('agent_shield.guard.agent_title'))}</h3>
            <p class="as-muted">${esc(t('agent_shield.guard.agent_help'))}</p>
            <div id="as-g-agent" aria-live="polite">${agentHtml()}</div>
        </div>`;
        await loadAgent();
        renderAgentList();
    }

    async function refreshAgent() {
        if (!state.agentSlot || !document.body.contains(state.agentSlot)) return;
        await loadAgent();
        renderAgentList();
    }

    // --- decisions --------------------------------------------------------------------------------

    function findRequest(id) {
        const n = Number(id);
        return state.pending.find(r => Number(r.id) === n) || state.agentRows.find(r => Number(r.id) === n) || null;
    }

    async function decide(id, action, okKey) {
        if (state.busy) return;
        state.busy = true;
        try {
            await Omnia.api.post(`/api/agent-shield/guard/requests/${Number(id)}/${action}`, {});
            ui().toast(t(okKey), 'success');
        } catch (e) {
            console.debug(`Agent Shield request not ${action}d`, e);
            ui().toast(ui().errorText(e), 'error');
        }
        state.busy = false;
        await Promise.all([refresh(), refreshAgent()]);
    }

    async function approve(id) {
        const r = findRequest(id);
        if (r && ui().ids(r.flags).length) {
            const ok = await ui().confirmDanger('agent_shield.guard.flagged_title', t('agent_shield.guard.flagged_text'), 'agent_shield.action.approve');
            if (!ok) return;
        }
        await decide(id, 'approve', 'agent_shield.done.approved');
    }

    async function reject(id) {
        await decide(id, 'reject', 'agent_shield.done.rejected');
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.guard = { mount, refresh, mountAgent, refreshAgent, approve, reject };
})(window);
