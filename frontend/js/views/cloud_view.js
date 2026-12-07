// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud: view "cloud" (session 16b, Admin only, area inventario-hardware).
// A read-only check of the company's AWS, Azure, Google Cloud and Hetzner accounts: the machines and
// other resources next to the LAN, and the dangerous settings fixed rules flag.
// Tabs: accounts (cloud_accounts.js + cloud_account_form.js), inventory (cloud_inventory.js), findings
// (cloud_findings.js). Every tab reads GET /api/cloud/accounts through this module. Every /api/cloud/
// route is Admin only on the server (reads included): other users get a short explanation and no request.
// Omnia never changes anything in the cloud and never claims an account is safe: the limits box says so.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const TABS = {
        accounts: 'cloud.tab.accounts',
        inventory: 'cloud.tab.inventory',
        findings: 'cloud.tab.findings'
    };
    // tab id -> module name under Omnia.cloud
    const MODULES = { accounts: 'accounts', inventory: 'inventory', findings: 'findings' };
    const LIMITS = ['cloud.limit.read_only', 'cloud.limit.no_proof', 'cloud.limit.not_checked', 'cloud.limit.privacy'];

    const state = { root: null, tab: 'accounts', accounts: [], loaded: false, error: false, filter: '' };

    const ui = () => Omnia.cloud.ui;
    const esc = value => ui().esc(value);

    function accounts() {
        return state.accounts;
    }

    function accountById(id) {
        const n = Number(id);
        return state.accounts.find(a => Number(a.id) === n) || null;
    }

    function accountName(id) {
        const account = accountById(id);
        return account ? String(account.name || '') : `#${Number(id) || 0}`;
    }

    // the account the inventory and findings tabs are limited to ('' = every account)
    function filter() {
        return state.filter;
    }

    async function loadAccounts() {
        try {
            const res = await Omnia.api.get('/api/cloud/accounts', { withStatus: true });
            state.error = !res || !res.ok;
            state.accounts = res && res.ok ? ui().listOf(res.data, 'accounts') : [];
        } catch (e) {
            console.debug('Cloud accounts not loaded', e);
            state.error = true;
            state.accounts = [];
        }
        if (state.filter && !accountById(state.filter)) state.filter = '';
        state.loaded = true;
        return state.accounts;
    }

    function tabButton(id) {
        const active = state.tab === id;
        return `<button type="button" role="tab" class="cloud-tab${active ? ' cloud-tab-active' : ''}" aria-selected="${active ? 'true' : 'false'}"
            data-on-click="Omnia.cloud.view.showTab" data-args="${esc(JSON.stringify([id]))}">${esc(t(TABS[id]))}</button>`;
    }

    function filterSelect() {
        if (state.tab === 'accounts' || state.accounts.length < 2) return '';
        const options = state.accounts.map(a => {
            const id = String(Number(a.id));
            const selected = state.filter === id ? ' selected' : '';
            return `<option value="${esc(id)}"${selected}>${esc(a.name || `#${Number(a.id)}`)} (${esc(ui().label(Omnia.cloud.labels.PROVIDER, a.provider))})</option>`;
        }).join('');
        return `<label class="cloud-filter">${esc(t('cloud.filter.account'))}
            <select id="cloud-account-filter" data-on-change="Omnia.cloud.view.setFilter" data-args="${esc(JSON.stringify(['$value']))}">
                <option value="">${esc(t('cloud.filter.all_accounts'))}</option>${options}
            </select></label>`;
    }

    function renderBar() {
        const bar = state.root && state.root.querySelector('#cloud-tabs');
        if (bar) bar.innerHTML = Object.keys(TABS).map(tabButton).join('');
        const slot = state.root && state.root.querySelector('#cloud-filter-slot');
        if (slot) slot.innerHTML = filterSelect();
    }

    function limitsBox() {
        const items = LIMITS.map(k => `<li>${esc(t(k))}</li>`).join('');
        return `<details class="cloud-limits"><summary>${esc(t('cloud.limits_title'))}</summary><ul>${items}</ul></details>`;
    }

    function agentHint() {
        return `<div class="cloud-hint">
            <p>🖥️ ${esc(t('cloud.agent_hint'))}</p>
            <button type="button" class="btn" data-on-click="Omnia.cloud.view.openAgentGuide">${esc(t('cloud.agent_hint_open'))}</button>
        </div>`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <section class="workspace-panel cloud-view" aria-labelledby="cloud-title">
                <div class="cloud-header">
                    <h2 id="cloud-title">☁️ ${esc(t('cloud.title'))}</h2>
                    <p class="vuln-muted">${esc(t('cloud.subtitle'))}</p>
                </div>
                ${limitsBox()}
                ${agentHint()}
                <div class="cloud-bar">
                    <div id="cloud-tabs" class="cloud-tabs" role="tablist" aria-label="${esc(t('cloud.title'))}"></div>
                    <div id="cloud-filter-slot"></div>
                </div>
                <p id="cloud-load-error" class="vuln-banner vuln-banner-warn" role="alert" hidden>${esc(t('cloud.load_error'))}</p>
                <div id="cloud-tab-body" role="tabpanel" aria-live="polite"></div>
            </section>`;
        renderBar();
        mountTab();
    }

    function showLoadError() {
        const el = state.root && state.root.querySelector('#cloud-load-error');
        if (el) el.hidden = !state.error;
    }

    function mountTab() {
        const body = state.root && state.root.querySelector('#cloud-tab-body');
        const mod = Omnia.cloud[MODULES[state.tab]];
        showLoadError();
        if (body && mod && typeof mod.mount === 'function') return mod.mount(body);
        return undefined;
    }

    function showTab(id) {
        if (!Object.prototype.hasOwnProperty.call(TABS, id)) return undefined;
        state.tab = id;
        renderBar();
        return mountTab();
    }

    function setFilter(value) {
        const id = Number(value);
        state.filter = Number.isSafeInteger(id) && id > 0 && accountById(id) ? String(id) : '';
        return mountTab();
    }

    // shows one account's inventory or findings (from the accounts list)
    function openFor(tab, id) {
        if (!accountById(id) || (tab !== 'inventory' && tab !== 'findings')) return undefined;
        state.filter = String(Number(id));
        return showTab(tab);
    }

    // after a change: the account list, then the bar and the current tab
    async function reload() {
        await loadAccounts();
        renderBar();
        return mountTab();
    }

    // the server agent instruction of the Server page (server_monitor_actions.js), or that page
    function openAgentGuide() {
        if (typeof window.openConnectRemoteServerModal === 'function') {
            window.openConnectRemoteServerModal();
        } else if (typeof window.loadView === 'function') {
            window.loadView('server', t('cloud.agent_hint_open'));
        }
    }

    async function renderCloudView(container) {
        state.root = container;
        if (!ui().isAdmin()) {
            container.innerHTML = `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('cloud.admin_only'))}</p>`;
            return;
        }
        state.tab = 'accounts';
        state.filter = '';
        state.loaded = false;
        state.error = false;
        state.accounts = [];
        render();
        await loadAccounts();
        render();
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.view = {
        render: renderCloudView, showTab, setFilter, openFor, reload, openAgentGuide,
        accounts, accountById, accountName, filter, isLoaded: () => state.loaded
    };
})(window);
