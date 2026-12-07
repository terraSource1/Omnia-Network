// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 19f): the detail of one server, read over SSH or sent by the
// Omnia agent (opened from views/host_inventory_list.js, views/ssh_hosts.js and
// views/endpoint_agent_detail.js). Tabs: packages (search, pages of 100), listening ports,
// connections, security updates the server's own package manager reports, vulnerabilities
// (already exploited first; a CVE matched on a Debian/Ubuntu upstream version carries the badge
// "possible false positive"), "to fix" (session 20a-net: read-only checks of a public server, each
// with Omnia's fix command, shown and never run). Every value comes from the server (attacker data): escaped;
// numbers through num(). A process the read-only account cannot see is shown as such, never
// guessed. Paths and field names live in views/host_inventory_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const TABS = ['packages', 'ports', 'connections', 'updates', 'vulns', 'checks'];
    // literal key tables (the unused-key check reads keys as written)
    const TAB_KEYS = {
        packages: 'host_inventory.tab.packages', ports: 'host_inventory.tab.ports', connections: 'host_inventory.tab.connections',
        updates: 'host_inventory.tab.updates', vulns: 'host_inventory.tab.vulns', checks: 'host_inventory.tab.checks'
    };
    const CHECK_KEYS = {
        ssh_password_authentication: 'server_checks.check.ssh_password_authentication', ssh_permit_root_login: 'server_checks.check.ssh_permit_root_login',
        ssh_pubkey_authentication: 'server_checks.check.ssh_pubkey_authentication', intrusion_ban: 'server_checks.check.intrusion_ban',
        auto_updates: 'server_checks.check.auto_updates', exposed_port: 'server_checks.check.exposed_port'
    };
    const NOT_CHECKED_KEYS = {
        sshd: 'server_checks.not_checked.sshd', intrusion_ban: 'server_checks.not_checked.intrusion_ban', auto_updates: 'server_checks.not_checked.auto_updates'
    };
    const TRUNCATED_KEYS = {
        packages: 'host_inventory.truncated.packages', ports: 'host_inventory.truncated.ports',
        connections: 'host_inventory.truncated.connections', updates: 'host_inventory.truncated.updates'
    };
    const SEVERITY_KEYS = {
        CRITICAL: 'vuln.severity.critical', HIGH: 'vuln.severity.high', MEDIUM: 'vuln.severity.medium',
        LOW: 'vuln.severity.low', UNKNOWN: 'vuln.severity.unknown'
    };

    const state = { slot: null, kind: 'ssh', id: null, name: '', status: 'idle', code: '', data: null, tab: 'packages', query: '', page: 1, seq: 0 };

    const A = () => Omnia.hostInventory.api;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));

    function table(columns, rows, emptyKey) {
        if (!rows.length) return `<p class="endpoint-muted">${esc(t(emptyKey))}</p>`;
        const head = columns.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="table-scroll"><table class="data-table hinv-table"><thead><tr>${head}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
    }

    /// address:port, with brackets around an IPv6 address
    function endpoint(addr, port) {
        const a = String(addr || '*');
        const shown = a.includes(':') && !a.startsWith('[') ? `[${a}]` : a;
        return port === null || port === undefined ? shown : `${shown}:${port}`;
    }

    function processCell(name, pid) {
        if (!name) return `<span class="endpoint-muted">${esc(t('host_inventory.process_hidden'))}</span>`;
        return pid === null ? esc(name) : `${esc(name)} <small class="endpoint-muted">(${esc(t('host_inventory.pid', { pid }))})</small>`;
    }

    function truncated(tab) {
        const m = state.data.meta;
        const flag = { packages: m.packagesTruncated, ports: m.portsTruncated, connections: m.connectionsTruncated, updates: m.updatesTruncated }[tab];
        return flag ? `<p class="endpoint-warning">${esc(t(TRUNCATED_KEYS[tab]))}</p>` : '';
    }

    // ---- tabs --------------------------------------------------------------------------------------
    function packagesPanel() {
        const p = state.data.packages;
        const rows = p.items.map(x => `<tr><td>${esc(x.name)}</td><td><code>${esc(x.version)}</code></td><td>${esc(x.kind)}</td></tr>`);
        const pager = p.pages > 1 ? `<div class="endpoint-actions hinv-pager">
                <button type="button" class="btn" ${p.page <= 1 ? 'disabled' : ''} data-on-click="Omnia.hostInventory.detail.goPage" data-args="${args([p.page - 1])}">${esc(t('host_inventory.page.prev'))}</button>
                <span>${esc(t('host_inventory.page.of', { page: p.page, pages: p.pages }))}</span>
                <button type="button" class="btn" ${p.page >= p.pages ? 'disabled' : ''} data-on-click="Omnia.hostInventory.detail.goPage" data-args="${args([p.page + 1])}">${esc(t('host_inventory.page.next'))}</button>
            </div>` : '';
        return `<form class="endpoint-enrol" data-on-submit="Omnia.hostInventory.detail.search" data-prevent="1" role="search" autocomplete="off">
                <label>${esc(t('host_inventory.search'))} <input type="search" id="hinv-search" maxlength="100" autocomplete="off" spellcheck="false" value="${esc(state.query)}"></label>
                <button type="submit" class="btn">${esc(t('host_inventory.search_button'))}</button>
            </form>
            <p class="endpoint-muted">${esc(t('host_inventory.packages_total', { n: p.total }))}</p>
            ${truncated('packages')}
            ${table(['host_inventory.col.package', 'host_inventory.col.version', 'host_inventory.col.package_kind'], rows, state.query ? 'host_inventory.empty.search' : 'host_inventory.empty.packages')}
            ${pager}`;
    }

    function portsPanel() {
        const rows = state.data.ports.map(p => `<tr><td>${esc(p.proto)}</td><td><code>${esc(endpoint(p.addr, null))}</code></td>
            <td>${esc(p.port === null ? '—' : p.port)}</td><td>${processCell(p.process, p.pid)}</td></tr>`);
        return `${truncated('ports')}${table(['host_inventory.col.proto', 'host_inventory.col.address', 'host_inventory.col.port', 'host_inventory.col.process'], rows, 'host_inventory.empty.ports')}
            <p class="endpoint-muted">${esc(t('host_inventory.process_hidden_help'))}</p>`;
    }

    function connectionsPanel() {
        const rows = state.data.connections.map(c => `<tr><td>${esc(c.proto)}</td><td><code>${esc(endpoint(c.local, c.localPort))}</code></td>
            <td><code>${esc(endpoint(c.remote, c.remotePort))}</code></td><td>${esc(c.state || '—')}</td><td>${processCell(c.process, c.pid)}</td></tr>`);
        return `${truncated('connections')}${table(['host_inventory.col.proto', 'host_inventory.col.local', 'host_inventory.col.remote', 'host_inventory.col.state', 'host_inventory.col.process'], rows, 'host_inventory.empty.connections')}`;
    }

    function updatesPanel() {
        const rows = state.data.updates.map(u => `<tr><td>${esc(u.package)}</td><td><code>${esc(u.installed || '—')}</code></td>
            <td><code>${esc(u.available || '—')}</code></td><td>${esc(u.originKey ? t(u.originKey) : u.origin || '—')}</td></tr>`);
        return `<p class="endpoint-muted">${esc(t('host_inventory.updates_help'))}</p>${truncated('updates')}
            ${table(['host_inventory.col.package', 'host_inventory.col.installed', 'host_inventory.col.available', 'host_inventory.col.origin'], rows, 'host_inventory.empty.updates')}`;
    }

    function severity(f) {
        const sev = SEVERITY_KEYS[f.severity] ? f.severity : 'UNKNOWN';
        const score = f.cvss === null ? '' : ` ${f.cvss.toFixed(1)}`;
        return `<span class="vuln-sev vuln-sev-${esc(sev.toLowerCase())}">${esc(t(SEVERITY_KEYS[sev]))}${esc(score)}</span>`;
    }

    function vulnsPanel() {
        const findings = state.data.findings;
        const rows = findings.map(f => {
            const kev = f.kev ? ` <span class="vuln-kev" title="${esc(t('vuln.kev_help'))}">${esc(t('vuln.kev'))}</span>` : '';
            const maybe = f.maybePatched ? `<br><span class="hinv-maybe-patched" title="${esc(t('host_inventory.maybe_patched_help'))}">${esc(t('host_inventory.maybe_patched'))}</span>` : '';
            const fixed = f.fixed ? `<code>${esc(f.fixed)}</code>` : `<span class="endpoint-muted">${esc(t('vuln.fixed_unknown'))}</span>`;
            return `<tr class="${f.kev ? 'vuln-row-kev' : ''}"><td><code>${esc(f.cve)}</code>${kev}${maybe}</td><td>${severity(f)}</td>
                <td>${esc(f.product)}</td><td><code>${esc(f.version)}</code></td><td>${fixed}</td><td class="vuln-summary">${esc(f.summary)}</td></tr>`;
        });
        const note = findings.some(f => f.maybePatched) ? `<p class="endpoint-warning">${esc(t('host_inventory.maybe_patched_help'))}</p>` : '';
        return `${note}${table(['vuln.col.cve', 'vuln.col.severity', 'vuln.col.product', 'vuln.col.version', 'vuln.col.fixed', 'vuln.col.summary'], rows, 'host_inventory.empty.vulns')}`;
    }

    function checksPanel() {
        const c = state.data.serverChecks;
        if (!c) return `<p class="endpoint-muted">${esc(t('server_checks.not_read'))}</p>`;
        const rows = c.toFix.map(f => {
            const sev = f.severity.toUpperCase();
            const fix = f.fix ? `<code class="hinv-fix">${esc(f.fix)}</code>` : `<span class="endpoint-muted">${esc(t('server_checks.no_command'))}</span>`;
            return `<tr><td><span class="vuln-sev vuln-sev-${esc(f.severity)}">${esc(t(SEVERITY_KEYS[sev]))}</span></td>
                <td>${esc(CHECK_KEYS[f.check] ? t(CHECK_KEYS[f.check]) : f.check)}</td><td>${f.subject ? `<code>${esc(f.subject)}</code>` : '—'}</td><td>${fix}</td></tr>`;
        });
        const notChecked = c.notChecked.filter(id => NOT_CHECKED_KEYS[id]).map(id => `<li>${esc(t(NOT_CHECKED_KEYS[id]))}</li>`).join('');
        const portHelp = c.toFix.some(f => f.check === 'exposed_port') ? `<p class="endpoint-muted">${esc(t('server_checks.port_help'))}</p>` : '';
        return `<p class="endpoint-muted">${esc(t('server_checks.intro'))}</p>
            ${table(['vuln.col.severity', 'server_checks.col.check', 'server_checks.col.seen', 'server_checks.col.fix'], rows, 'server_checks.none')}
            ${portHelp}${notChecked ? `<ul class="endpoint-warning">${notChecked}</ul>` : ''}`;
    }

    const PANELS = { packages: packagesPanel, ports: portsPanel, connections: connectionsPanel, updates: updatesPanel, vulns: vulnsPanel, checks: checksPanel };

    function tabCount(tab) {
        const d = state.data;
        const checks = d.serverChecks ? d.serverChecks.toFix.length : '—';
        return { packages: d.packages.total, ports: d.ports.length, connections: d.connections.length, updates: d.updates.length, vulns: d.findings.length, checks }[tab];
    }

    function tabsHtml() {
        return TABS.map(tab => {
            const active = state.tab === tab;
            return `<button type="button" class="hinv-tab ${active ? 'active' : ''}" role="tab" id="hinv-tab-${esc(tab)}" aria-controls="hinv-panel"
                aria-selected="${active ? 'true' : 'false'}" tabindex="${active ? '0' : '-1'}"
                data-on-click="Omnia.hostInventory.detail.showTab" data-args="${args([tab])}">${esc(t(TAB_KEYS[tab]))} <span class="hinv-tab-count">${esc(tabCount(tab))}</span></button>`;
        }).join('');
    }

    function metaHtml() {
        const m = state.data.meta;
        const error = m.lastError ? `<p class="endpoint-bad" role="alert">${esc(A().errorText(m.lastError))}</p>` : '';
        return `<dl class="endpoint-facts">
                <div><dt>${esc(t('host_inventory.col.os'))}</dt><dd>${esc(m.os || '—')}</dd></div>
                <div><dt>${esc(t('host_inventory.hostname'))}</dt><dd>${esc(m.hostname || '—')}</dd></div>
                <div><dt>${esc(t('host_inventory.col.collected'))}</dt><dd>${esc(A().when(m.collectedAt))}</dd></div>
            </dl>${error}`;
    }

    function body() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status === 'forbidden') return `<p class="endpoint-muted">🔒 ${esc(t('host_inventory.no_access'))}</p>`;
        if (state.status === 'missing') return `<p class="endpoint-muted">${esc(A().refusalText('not_found'))}</p>`;
        if (state.status !== 'ok' || !state.data) return `<p class="endpoint-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        return `${metaHtml()}
            <nav class="hinv-tabs" role="tablist" aria-label="${esc(t('host_inventory.tabs_label'))}">${tabsHtml()}</nav>
            <div class="hinv-panel" role="tabpanel" id="hinv-panel" aria-labelledby="hinv-tab-${esc(state.tab)}">${PANELS[state.tab]()}</div>${Omnia.serverExtras ? Omnia.serverExtras.html(state.kind, state.id) : ''}${Omnia.serviceDiscovery ? Omnia.serviceDiscovery.html(state.kind, state.id) : ''}`;
    }

    function render() {
        if (!state.slot) return;
        if (state.status === 'idle') {
            state.slot.innerHTML = '';
            return;
        }
        state.slot.innerHTML = `
            <section class="glass-panel endpoint-section hinv-detail" id="hinv-detail" aria-live="polite">
                <div class="endpoint-section-head">
                    <h3>${esc(t('host_inventory.detail_title', { name: state.name || state.data && state.data.name || '—' }))}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.hostInventory.detail.close">${esc(t('endpoint.detail.close'))}</button>
                </div>
                ${body()}
            </section>`;
    }

    async function fetchDetail() {
        const seq = ++state.seq;
        const res = await A().loadDetail(state.kind, state.id, state.query, state.page).catch(() => ({ status: 'error' }));
        if (seq !== state.seq) return; // another host or page was asked for meanwhile
        state.status = res.status;
        state.code = res.code || '';
        state.data = res.data || null;
        render();
    }

    async function open(slot, kind, id, name) {
        const hostId = Number(id);
        if (!slot || !Number.isInteger(hostId) || hostId <= 0) return;
        // one detail at a time: the previous place is emptied
        if (state.slot && state.slot !== slot) state.slot.innerHTML = '';
        Object.assign(state, { slot, kind: kind === 'agent' ? 'agent' : 'ssh', id: hostId, name: String(name || ''), status: 'loading', data: null, tab: 'packages', query: '', page: 1 });
        render();
        await fetchDetail();
        if (state.slot && state.slot.scrollIntoView) state.slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function showTab(tab) {
        if (!TABS.includes(tab) || state.status !== 'ok') return;
        state.tab = tab;
        render();
        const button = state.slot && state.slot.querySelector(`#hinv-tab-${tab}`);
        if (button && typeof button.focus === 'function') button.focus();
    }

    function search() {
        const input = state.slot && state.slot.querySelector('#hinv-search');
        state.query = input ? String(input.value || '').trim().slice(0, 100) : '';
        state.page = 1;
        return fetchDetail();
    }

    function goPage(page) {
        const n = Number(page);
        if (!state.data || !Number.isInteger(n) || n < 1 || n > state.data.packages.pages) return;
        state.page = n;
        return fetchDetail();
    }

    function close() {
        state.seq++;
        state.status = 'idle';
        state.data = null;
        render();
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.detail = { open, close, showTab, search, goPage, state };
})(window);
