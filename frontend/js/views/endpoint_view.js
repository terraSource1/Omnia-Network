// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: view "Endpoint" (route "endpoint"), put in order in session 4m.
// At the top four numbers (connected, offline, to update, with warnings: rules in
// views/endpoint_summary.js); each one opens its tab with the matching filter. Below, four tabs
// (role=tablist; arrow keys, Home and End move between them; the chosen tab is kept for the session):
// - "PC e server" (default): the Omnia agents with "Connect a PC or server" (views/endpoint_agents.js,
//   views/endpoint_connect.js, Omnia.endpoint.agents) and a link to their central settings, which
//   live in Configurazione › Moduli (views/agent_config_view.js mounted by settings.js);
// - "Aggiornamenti": agent updates from Omnia (views/agent_updates.js, Omnia.endpoint.updates);
// - "Senza agente": Windows PCs over WinRM (views/winrm_hosts.js, Omnia.endpoint.winrm) and Linux
//   servers over SSH (views/ssh_hosts.js, Omnia.hostInventory.ssh);
// - "Server su internet": the WireGuard tunnel (views/server_tunnel.js, Omnia.endpoint.tunnel).
// The server inventory of each PC or server (packages, ports, connections) opens from its own
// details (views/endpoint_agent_detail.js, the SSH row), no longer as a panel of its own.
// Every part is mounted at once, as before (the numbers need the agents and the updates); the
// modules call Omnia.endpoint.page.changed() after each load to refresh the numbers.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.endpoint = Omnia.endpoint || {};

    const STORE_KEY = 'omnia_endpoint_tab';
    // literal key tables (the unused-key check reads keys as written)
    const TABS = [
        ['agents', 'endpoint.tab.agents'], ['updates', 'endpoint.tab.updates'],
        ['agentless', 'endpoint.tab.agentless'], ['internet', 'endpoint.tab.internet']
    ];
    // [number, label, explanation, tab it opens, filter there, colour]
    const NUMBERS = [
        ['online', 'endpoint.summary.online', 'endpoint.summary.online_help', 'agents', 'online', 'ok'],
        ['offline', 'endpoint.summary.offline', 'endpoint.summary.offline_help', 'agents', 'offline', 'bad'],
        ['outdated', 'endpoint.summary.outdated', 'endpoint.summary.outdated_help', 'updates', 'outdated', 'warn'],
        ['alerts', 'endpoint.summary.alerts', 'endpoint.summary.alerts_help', 'agents', 'alert', 'warn']
    ];

    const state = { root: null, tab: 'agents' };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function known(tab) {
        return TABS.some(([id]) => id === tab);
    }

    function storedTab() {
        try {
            const tab = window.sessionStorage ? window.sessionStorage.getItem(STORE_KEY) : null;
            return known(tab) ? tab : 'agents';
        } catch (e) {
            return 'agents';
        }
    }

    function storeTab(tab) {
        try {
            if (window.sessionStorage) window.sessionStorage.setItem(STORE_KEY, tab);
        } catch (e) { /* the tab is simply not remembered */ }
    }

    function numbersHtml() {
        const buttons = NUMBERS.map(([id, label, help, , , tone]) => `<button type="button" class="endpoint-num endpoint-num-${esc(tone)}"
                title="${esc(t(help))}" data-on-click="Omnia.endpoint.page.go" data-args="${args([id])}">
                <strong id="endpoint-num-${esc(id)}">–</strong><span>${esc(t(label))}</span></button>`).join('');
        return `<div class="endpoint-summary" role="group" aria-label="${esc(t('endpoint.summary.label'))}">${buttons}</div>`;
    }

    function tabsHtml() {
        const tabs = TABS.map(([id, label]) => {
            const on = id === state.tab;
            return `<button type="button" role="tab" class="endpoint-tab" id="endpoint-tab-${esc(id)}" data-tab="${esc(id)}" aria-controls="endpoint-panel-${esc(id)}"
                aria-selected="${on ? 'true' : 'false'}" tabindex="${on ? '0' : '-1'}" data-on-click="Omnia.endpoint.page.showTab" data-args="${args([id])}">${esc(t(label))}<span
                class="endpoint-pill" id="endpoint-pill-${esc(id)}" hidden></span></button>`;
        }).join('');
        return `<div class="endpoint-tabs" role="tablist" aria-label="${esc(t('endpoint.tabs.label'))}"
            data-on-keydown="Omnia.endpoint.page.tabKey" data-args='["$event"]'>${tabs}</div>`;
    }

    function panel(id, body) {
        return `<div role="tabpanel" class="endpoint-panel" id="endpoint-panel-${esc(id)}" aria-labelledby="endpoint-tab-${esc(id)}" tabindex="0"${id === state.tab ? '' : ' hidden'}>${body}</div>`;
    }

    function pageHtml() {
        const bodies = {
            agents: `<div id="endpoint-agents-slot"></div>
                <p class="endpoint-central-link">${esc(t('endpoint.central_settings'))}
                    <button type="button" class="btn btn-ghost btn-sm" data-on-click="Omnia.endpoint.page.openCentralSettings">${esc(t('config.title') + ' › ' + t('config.group.modules.name'))}</button></p>`,
            updates: '<div id="endpoint-updates-slot"></div>',
            agentless: `<p class="endpoint-note">${esc(t('endpoint.agentless.intro'))}</p>
                <div id="endpoint-winrm-slot"></div><div id="endpoint-ssh-slot"></div>`,
            internet: '<div id="endpoint-tunnel-slot"></div>'
        };
        const panels = TABS.map(([id]) => panel(id, bodies[id])).join('');
        return `
            <div class="endpoint-view">
                <header class="endpoint-header">
                    <h2>${esc(t('endpoint.title'))}</h2>
                    <p class="endpoint-muted">${esc(t('endpoint.intro'))}</p>
                </header>
                ${numbersHtml()}
                ${tabsHtml()}
                ${panels}
            </div>`;
    }

    function find(selector) {
        return state.root && state.root.isConnected !== false ? state.root.querySelector(selector) : null;
    }

    /// Shows one tab and its panel; `focus` moves the keyboard focus to the tab (arrow keys, numbers).
    function showTab(tab, focus) {
        if (!known(tab)) return;
        state.tab = tab;
        storeTab(tab);
        for (const [id] of TABS) {
            const button = find('#endpoint-tab-' + id);
            const box = find('#endpoint-panel-' + id);
            if (button) {
                button.setAttribute('aria-selected', id === tab ? 'true' : 'false');
                button.setAttribute('tabindex', id === tab ? '0' : '-1');
            }
            if (box) box.hidden = id !== tab;
        }
        const chosen = find('#endpoint-tab-' + tab);
        if (focus === true && chosen && typeof chosen.focus === 'function') chosen.focus();
    }

    /// Arrow keys, Home and End on the tab list (WAI-ARIA tabs pattern, automatic activation).
    function tabKey(event) {
        const current = event && event.target && event.target.getAttribute ? event.target.getAttribute('data-tab') : null;
        const at = TABS.findIndex(([id]) => id === current);
        if (at < 0) return;
        const moves = { ArrowRight: at + 1, ArrowLeft: at - 1 + TABS.length, Home: 0, End: TABS.length - 1 };
        if (!Object.prototype.hasOwnProperty.call(moves, event.key)) return;
        event.preventDefault();
        showTab(TABS[moves[event.key] % TABS.length][0], true);
    }

    /// A number at the top: its tab with the matching filter.
    function go(id) {
        const entry = NUMBERS.find(n => n[0] === id);
        if (!entry) return;
        const [, , , tab, filter] = entry;
        const part = tab === 'updates' ? Omnia.endpoint.updates : Omnia.endpoint.agents;
        if (part && typeof part.setFilter === 'function') part.setFilter(filter);
        showTab(tab, true);
    }

    function setText(selector, value) {
        const el = find(selector);
        if (el) el.textContent = value === null || value === undefined ? '–' : String(value);
    }

    function setPill(tab, value) {
        const el = find('#endpoint-pill-' + tab);
        if (!el) return;
        el.textContent = value === null || value === undefined ? '' : String(value);
        el.hidden = value === null || value === undefined;
    }

    function countOf(list) {
        return Array.isArray(list) ? list.length : null;
    }

    /// The numbers and the tab counters, from what the parts loaded (no request here).
    function changed() {
        const summary = Omnia.endpoint.summary;
        if (!find('#endpoint-num-online') || !summary || !Omnia.endpoint.agentList) return;
        const agents = Omnia.endpoint.agents && Omnia.endpoint.agents.state;
        const updates = Omnia.endpoint.updates && Omnia.endpoint.updates.state;
        const all = agents && agents.status === 'ok' && agents.data ? agents.data.agents || [] : null;
        const ups = updates && updates.status === 'ok' && updates.data ? updates.data.agents || [] : null;
        const n = summary.counts(all, agents ? agents.hits : [], ups);
        NUMBERS.forEach(([id]) => setText('#endpoint-num-' + id, n[id]));
        setPill('agents', n.live);
        setPill('updates', n.outdated);
        const winrm = Omnia.endpoint.winrm && Omnia.endpoint.winrm.state;
        const ssh = Omnia.hostInventory && Omnia.hostInventory.ssh && Omnia.hostInventory.ssh.state;
        const pcs = winrm && winrm.status === 'ok' && winrm.data ? countOf(winrm.data.hosts) : null;
        const servers = ssh && ssh.status === 'ok' ? countOf(ssh.hosts) : null;
        setPill('agentless', pcs === null && servers === null ? null : (pcs || 0) + (servers || 0));
        const tunnel = Omnia.endpoint.tunnel && Omnia.endpoint.tunnel.state;
        setPill('internet', tunnel && !tunnel.loadFailed ? countOf(tunnel.tunnels) : null);
    }

    /// "Central settings of the agents": Configurazione › Moduli, at the agents section.
    async function openCentralSettings() {
        try {
            if (window.sessionStorage) window.sessionStorage.setItem('omnia_settings_active_tab', 'modules');
        } catch (e) { /* Configurazione then opens on its summary */ }
        if (typeof window.loadView === 'function') await window.loadView('settings', t('config.title'));
        const nav = Omnia.settings && Omnia.settings.nav;
        if (nav && typeof document !== 'undefined' && document.querySelector('.cfg-shell')) nav.open('modules', 'cfg-agent-config-card');
    }

    window.renderEndpointView = async function(content) {
        // every part of this page reads Admin-only routes: other roles get one clear line, no requests
        if (!(typeof window.canDo === 'function' && window.canDo('admin'))) {
            content.innerHTML = `
            <div class="endpoint-view">
                <header class="endpoint-header"><h2>${esc(t('endpoint.title'))}</h2></header>
                <p class="endpoint-muted">🔒 ${esc(t('endpoint.admin_only_page'))}</p>
            </div>`;
            return;
        }
        state.root = content;
        state.tab = storedTab();
        content.innerHTML = pageHtml();
        if (Omnia.endpoint.agents) Omnia.endpoint.agents.mount(content.querySelector('#endpoint-agents-slot'));
        // agent updates from Omnia (session 20b-conn C, views/agent_updates.js), Admin only
        if (Omnia.endpoint.updates) Omnia.endpoint.updates.mount(content.querySelector('#endpoint-updates-slot'));
        if (Omnia.endpoint.winrm) Omnia.endpoint.winrm.mount(content.querySelector('#endpoint-winrm-slot'));
        const inventory = Omnia.hostInventory || {};
        if (inventory.ssh) inventory.ssh.mount(content.querySelector('#endpoint-ssh-slot'));
        // "Server on the internet" (session 20a-net A): WireGuard tunnel to a rented server, Admin only
        if (Omnia.endpoint.tunnel) Omnia.endpoint.tunnel.mount(content.querySelector('#endpoint-tunnel-slot'));
    };

    Omnia.endpoint.page = { showTab, tabKey, go, changed, openCentralSettings, TABS, NUMBERS, state };
})(window);
