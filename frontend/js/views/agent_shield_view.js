// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: view "agent-shield" (route "agent-shield", session 14, Admin only, area settings).
// Protection for the company's own AI agents: an encrypted, signed vault of versions, a Linux sandbox,
// an egress proxy with a per-agent allow-list, a secrets broker, a tool-call guard, a hash-chained
// audit and a kill switch. Not the "Omnia Shield" view (virtual patching, shield_view.js).
// Tabs: overview (agent_shield_overview.js), inventory (agent_shield_inventory.js), agent detail
// (agent_shield_detail.js + agent_shield_policy.js), approvals (agent_shield_guard.js), audit
// (agent_shield_audit.js). Every tab reads GET /api/agent-shield/agents through this module.
// Polling: every 5 s while the view is on screen and the page visible; it stops once the view is gone.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const POLL_MS = 5000;
    const TABS = {
        overview: 'agent_shield.tab.overview',
        inventory: 'agent_shield.tab.inventory',
        detail: 'agent_shield.tab.detail',
        approvals: 'agent_shield.tab.approvals',
        audit: 'agent_shield.tab.audit'
    };
    // tab id → module name under Omnia.agentShield
    const MODULES = { overview: 'overview', inventory: 'inventory', detail: 'detail', approvals: 'guard', audit: 'audit' };

    const state = {
        root: null, tab: 'overview', agents: [], loaded: false, error: false,
        selectedId: null, timer: null, polling: false, pending: 0
    };

    const ui = () => Omnia.agentShield.ui;
    const esc = value => ui().esc(value);

    function moduleOf(tab) {
        return Omnia.agentShield[MODULES[tab]] || null;
    }

    function agents() {
        return state.agents;
    }

    function agentById(id) {
        const n = Number(id);
        return state.agents.find(a => Number(a.id) === n) || null;
    }

    function selected() {
        return agentById(state.selectedId);
    }

    function agentName(id) {
        const agent = agentById(id);
        return agent ? String(agent.name || '') : (id === null || id === undefined || id === '' ? '' : `#${Number(id)}`);
    }

    async function loadAgents() {
        try {
            const data = await Omnia.api.get(`/api/agent-shield/agents`);
            state.agents = ui().listOf(data, 'agents');
            state.error = false;
        } catch (e) {
            console.debug('Agent Shield agents not loaded', e);
            state.error = true;
        }
        state.loaded = true;
        return state.agents;
    }

    function tabButton(id) {
        const active = state.tab === id;
        const disabled = id === 'detail' && !selected();
        const count = id === 'approvals' && state.pending > 0 ? ` <span class="as-count">${Number(state.pending)}</span>` : '';
        const name = id === 'detail' && selected() ? `${t(TABS.detail)}: ${selected().name || ''}` : t(TABS[id]);
        return `<button type="button" role="tab" class="as-tab${active ? ' as-tab-active' : ''}" aria-selected="${active ? 'true' : 'false'}"
            ${disabled ? 'disabled' : ''} data-on-click="Omnia.agentShield.view.showTab" data-args="${esc(JSON.stringify([id]))}">${esc(name)}${count}</button>`;
    }

    function renderTabs() {
        const bar = state.root && state.root.querySelector('#as-tabs');
        if (bar) bar.innerHTML = Object.keys(TABS).map(tabButton).join('');
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <div class="as-view">
                <div class="as-header">
                    <h2>${esc(t('agent_shield.title'))}</h2>
                    <p class="as-muted">${esc(t('agent_shield.subtitle'))}</p>
                </div>
                <div id="as-tabs" class="as-tabs" role="tablist" aria-label="${esc(t('agent_shield.title'))}"></div>
                <p id="as-load-error" class="as-banner as-banner-warn" role="alert" hidden>${esc(t('agent_shield.load_error'))}</p>
                <div id="as-tab-body" role="tabpanel"></div>
            </div>`;
        renderTabs();
        mountTab();
    }

    function showLoadError() {
        const el = state.root && state.root.querySelector('#as-load-error');
        if (el) el.hidden = !state.error;
    }

    function mountTab() {
        const body = state.root && state.root.querySelector('#as-tab-body');
        const mod = moduleOf(state.tab);
        showLoadError();
        if (body && mod && typeof mod.mount === 'function') mod.mount(body);
    }

    function showTab(id) {
        if (!TABS[id] || (id === 'detail' && !selected())) return;
        state.tab = id;
        renderTabs();
        mountTab();
    }

    // opens the detail tab of one agent (from the inventory or the overview)
    function openAgent(id) {
        if (!agentById(id)) return;
        state.selectedId = Number(id);
        showTab('detail');
    }

    // after a change: the agent list, then the tab bar and the current tab's data
    async function reload() {
        await loadAgents();
        if (state.selectedId !== null && !selected()) {
            state.selectedId = null;
            if (state.tab === 'detail') state.tab = 'inventory';
            renderTabs();
            mountTab();
            return;
        }
        renderTabs();
        showLoadError();
        const mod = moduleOf(state.tab);
        if (mod && typeof mod.refresh === 'function') await mod.refresh();
    }

    function onScreen() {
        return !!(state.root && document.body.contains(state.root) && state.root.querySelector('.as-view'));
    }

    function stopPolling() {
        if (state.timer) clearInterval(state.timer);
        state.timer = null;
    }

    async function tick() {
        if (!onScreen()) {
            stopPolling();
            return;
        }
        if (document.visibilityState === 'hidden' || state.polling) return;
        state.polling = true;
        try {
            await reload();
        } finally {
            state.polling = false;
        }
    }

    function setPending(count) {
        const n = Math.max(0, Number(count) || 0);
        if (n === state.pending) return;
        state.pending = n;
        renderTabs();
    }

    async function renderAgentShieldView(container) {
        stopPolling();
        state.root = container;
        // every route is Admin only on the server: say so instead of a page of refusals
        if (typeof window.canDo !== 'function' || !window.canDo('admin')) {
            container.innerHTML = `<p class="as-banner as-banner-warn" role="alert">${esc(t('agent_shield.admin_only'))}</p>`;
            return;
        }
        state.tab = 'overview';
        state.loaded = false;
        state.error = false;
        state.selectedId = null;
        render();
        await loadAgents();
        render();
        state.timer = setInterval(tick, POLL_MS);
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.view = {
        render: renderAgentShieldView, showTab, openAgent, reload, agents, agentById, agentName,
        selected, setPending, isLoaded: () => state.loaded
    };
})(window);
