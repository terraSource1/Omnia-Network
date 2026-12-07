// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 19f): every server Omnia knows the software of, read over SSH
// or sent by the Omnia agent, with its counts (packages, listening ports, connections, security
// updates, vulnerabilities). Part of views/endpoint_view.js; Administrator and IT Manager only: the
// counts and the detail map the servers' weak points.
// A row opens its detail (views/host_inventory_detail.js) below the list. Names and systems come
// from the servers: escaped. Paths and field names live in views/host_inventory_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['host_inventory.col.server', 'host_inventory.col.source', 'host_inventory.col.os', 'host_inventory.col.collected',
        'host_inventory.tab.packages', 'host_inventory.tab.ports', 'host_inventory.tab.connections',
        'host_inventory.tab.updates', 'host_inventory.tab.vulns'];
    const SOURCE_KEYS = { ssh: 'host_inventory.source.ssh', agent: 'host_inventory.source.agent' };

    const state = { slot: null, status: 'loading', code: '', hosts: [] };

    const A = () => Omnia.hostInventory.api;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canRead() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function count(n, cls) {
        return n > 0 ? `<span class="${esc(cls)}">${esc(n)}</span>` : '0';
    }

    function row(h) {
        const a = esc(JSON.stringify([h.kind, h.id]));
        const error = h.lastError ? `<br><small class="endpoint-bad">${esc(A().errorText(h.lastError))}</small>` : '';
        const kev = h.kev > 0 ? ` <span class="vuln-kev">${esc(t('host_inventory.kev_count', { n: h.kev }))}</span>` : '';
        const maybe = h.possibleFalsePositives > 0
            ? `<br><span class="hinv-maybe-patched" title="${esc(t('host_inventory.maybe_patched_help'))}">${esc(t('host_inventory.possible_false_positives_count', { n: h.possibleFalsePositives }))}</span>` : '';
        const address = h.address ? `<br><small>${esc(h.address)}</small>` : '';
        const notes = [h.kind === 'ssh' && !h.enabled ? t('ssh_inventory.state.disabled') : '', h.revoked ? t('host_inventory.agent_revoked') : '',
            h.kind === 'agent' && h.lastSeen ? t('host_inventory.last_seen', { when: A().when(h.lastSeen) }) : ''].filter(Boolean);
        const note = notes.length ? `<br><small class="endpoint-muted">${esc(notes.join(' · '))}</small>` : '';
        return `<tr class="${h.revoked || !h.enabled ? 'endpoint-dim' : ''}">
            <td><button type="button" class="endpoint-link" data-on-click="Omnia.hostInventory.list.open" data-args="${a}">${esc(h.name || '—')}</button>${address}</td>
            <td>${esc(t(SOURCE_KEYS[h.kind]))}${note}</td>
            <td>${esc(h.os || '—')}</td>
            <td>${esc(A().when(h.collectedAt))}${error}</td>
            <td>${esc(h.packages)}</td><td>${esc(h.ports)}</td><td>${esc(h.connections)}</td>
            <td>${count(h.securityUpdates, 'endpoint-warn')}</td>
            <td>${count(h.findings, 'endpoint-bad')}${kev}${maybe}</td>
        </tr>`;
    }

    function body() {
        if (!canRead() || state.status === 'forbidden') return `<p class="endpoint-muted">🔒 ${esc(t('host_inventory.no_access'))}</p>`;
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status !== 'ok') return `<p class="endpoint-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        if (!state.hosts.length) return `<p class="endpoint-muted">${esc(t('host_inventory.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead>
            <tbody>${state.hosts.map(row).join('')}</tbody></table></div>`;
    }

    /// The section is built once; only the list is re-rendered, so an open detail stays.
    function render() {
        if (!state.slot) return;
        let target = state.slot.querySelector('#hinv-list-body');
        if (!target) {
            state.slot.innerHTML = `
                <section class="glass-panel endpoint-section" id="hinv-list-section">
                    <div class="endpoint-section-head">
                        <h3>📦 ${esc(t('host_inventory.heading'))}</h3>
                        <button type="button" class="btn" data-on-click="Omnia.hostInventory.list.load">${esc(t('endpoint.refresh'))}</button>
                    </div>
                    <p class="endpoint-muted">${esc(t('host_inventory.intro'))}</p>
                    <div id="hinv-list-body" aria-live="polite"></div>
                    <div id="hinv-list-detail-slot"></div>
                </section>`;
            target = state.slot.querySelector('#hinv-list-body');
        }
        target.innerHTML = body();
    }

    async function load() {
        if (canRead()) {
            const res = await A().loadHosts().catch(() => ({ status: 'error', hosts: [] }));
            state.status = res.status;
            state.code = res.code || '';
            state.hosts = res.hosts;
        }
        render();
    }

    function open(kind, id) {
        const h = state.hosts.find(x => x.kind === kind && x.id === Number(id));
        const slot = state.slot && state.slot.querySelector('#hinv-list-detail-slot');
        return h && slot && Omnia.hostInventory.detail ? Omnia.hostInventory.detail.open(slot, h.kind, h.id, h.name) : undefined;
    }

    function mount(slot) {
        Object.assign(state, { slot, status: 'loading', hosts: [] });
        slot.innerHTML = '';
        render();
        return load();
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.list = { mount, load, open, state };
})(window);
