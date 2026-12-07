// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Sensitive networks (session 19e, part D; medical networks of session 19b made general): the
// address ranges where Omnia only observes. One list, a kind per row (medical, industrial) and,
// for medical rows only, the opt-in "gentle identification". fleet_scanner.js puts
// #sensitive-networks-slot in the page and calls Omnia.sensitiveNetworks.mount(); only
// Administrators see and change the list (the server refuses the others anyway).
//   GET /api/it-assets/scan-config/sensitive-networks   {networks: [{network, kind, gentle_identification}], kinds, max, min_gap_ms}
//   PUT /api/it-assets/scan-config/sensitive-networks   {networks: [{network, kind, gentle_identification}]}
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PATH = '/api/it-assets/scan-config/sensitive-networks';
    const KINDS = ['medical', 'industrial'];
    // literal keys, so the unused-key check finds them
    const KIND_TEXT = {
        medical: { icon: '🏥', name: 'sensitive_networks.kind.medical', help: 'sensitive_networks.kind.medical_help' },
        industrial: { icon: '🏭', name: 'sensitive_networks.kind.industrial', help: 'sensitive_networks.kind.industrial_help' }
    };
    const ERROR_KEYS = {
        invalid_cidr: 'sensitive_networks.error.invalid',
        invalid_input: 'sensitive_networks.error.invalid',
        invalid_kind: 'sensitive_networks.error.invalid',
        duplicate_network: 'sensitive_networks.error.duplicate',
        gentle_not_allowed: 'sensitive_networks.error.gentle_industrial',
        too_many: 'sensitive_networks.error.too_many'
    };
    const state = { rows: [], max: 64, gap: 200, message: '', error: '' };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function slot() {
        return document.getElementById('sensitive-networks-slot');
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    // A row as the view keeps it; anything but a known kind is medical, and only medical rows
    // keep the gentle identification.
    function cleanRow(row) {
        const kind = row && KINDS.includes(row.kind) ? row.kind : 'medical';
        return {
            network: String((row && row.network) || '').trim(),
            kind,
            gentle: kind === 'medical' && !!(row && (row.gentle_identification || row.gentle))
        };
    }

    // What the server gets: rows without an address are left out.
    function payload(rows) {
        return rows.map(cleanRow).filter(row => row.network)
            .map(row => ({ network: row.network, kind: row.kind, gentle_identification: row.gentle }));
    }

    function html() {
        const full = state.rows.length >= state.max;
        return `
            <div class="workspace-panel sens-net">
                <strong>🛡️ ${esc(t('sensitive_networks.title'))}</strong>
                <p class="hosp-hint">${esc(t('sensitive_networks.why', { gap: state.gap }))}</p>
                <ul class="sens-net-kinds">
                    ${KINDS.map(kind => `<li><strong>${esc(KIND_TEXT[kind].icon)} ${esc(t(KIND_TEXT[kind].name))}</strong> — ${esc(t(KIND_TEXT[kind].help))}</li>`).join('')}
                </ul>
                ${state.rows.length ? `
                <table class="sens-net-table">
                    <thead><tr>
                        <th>${esc(t('sensitive_networks.col.network'))}</th>
                        <th>${esc(t('sensitive_networks.col.kind'))}</th>
                        <th>${esc(t('sensitive_networks.col.gentle'))}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${state.rows.map((row, index) => `
                        <tr>
                            <td><input type="text" class="panel-search-input sens-net-input" spellcheck="false" autocomplete="off" placeholder="198.51.100.0/24"
                                       aria-label="${esc(t('sensitive_networks.col.network'))}" value="${esc(row.network)}"
                                       data-on-input="Omnia.sensitiveNetworks.setNetwork" data-args="${esc(JSON.stringify([index, '$value']))}"></td>
                            <td><select class="panel-search-input sens-net-kind" aria-label="${esc(t('sensitive_networks.col.kind'))}"
                                        data-on-change="Omnia.sensitiveNetworks.setKind" data-args="${esc(JSON.stringify([index, '$value']))}">
                                ${KINDS.map(kind => `<option value="${esc(kind)}" ${row.kind === kind ? 'selected' : ''}>${esc(KIND_TEXT[kind].icon)} ${esc(t(KIND_TEXT[kind].name))}</option>`).join('')}
                            </select></td>
                            <td>${row.kind === 'medical' ? `
                                <label class="sens-net-switch">
                                    <input type="checkbox" role="switch" ${row.gentle ? 'checked' : ''}
                                           data-on-change="Omnia.sensitiveNetworks.setGentle" data-args="${esc(JSON.stringify([index, '$checked']))}">
                                    <span>${esc(t(row.gentle ? 'sensitive_networks.gentle_on' : 'sensitive_networks.gentle_off'))}</span>
                                </label>` : `<span class="sens-net-never">${esc(t('sensitive_networks.gentle_never'))}</span>`}</td>
                            <td><button type="button" class="panel-btn" aria-label="${esc(t('sensitive_networks.remove', { network: row.network }))}"
                                        data-on-click="Omnia.sensitiveNetworks.removeRow" data-args="${esc(JSON.stringify([index]))}">✕</button></td>
                        </tr>`).join('')}</tbody>
                </table>` : `<p class="hosp-hint">${esc(t('sensitive_networks.empty'))}</p>`}
                <p class="hosp-hint">${esc(t('sensitive_networks.gentle_help'))}</p>
                ${state.error ? `<div class="hosp-error" role="alert">${esc(state.error)}</div>` : ''}
                ${state.message ? `<div class="hosp-ok" role="status">${esc(state.message)}</div>` : ''}
                <div class="hosp-footer-actions">
                    <button type="button" class="panel-btn" ${full ? 'disabled' : ''} data-on-click="Omnia.sensitiveNetworks.addRow">＋ ${esc(t('sensitive_networks.add'))}</button>
                    <button type="button" class="panel-btn primary" data-on-click="Omnia.sensitiveNetworks.save">${esc(t('sensitive_networks.save'))}</button>
                </div>
            </div>`;
    }

    function render() {
        const el = slot();
        if (el) el.innerHTML = html();
    }

    async function mount() {
        const el = slot();
        if (!el || !isAdmin()) return;
        const data = await Omnia.api.get(PATH, { orNull: true });
        if (data) {
            state.rows = (Array.isArray(data.networks) ? data.networks : []).map(cleanRow);
            state.max = Number(data.max) || 64;
            state.gap = Number(data.min_gap_ms) || 200;
        }
        state.message = '';
        state.error = '';
        render();
    }

    function addRow() {
        if (state.rows.length >= state.max) return;
        state.rows.push(cleanRow({}));
        render();
    }

    function removeRow(index) {
        state.rows.splice(index, 1);
        render();
    }

    // typed text is kept without a redraw, so the field keeps the focus
    function setNetwork(index, value) {
        if (state.rows[index]) state.rows[index].network = String(value || '').trim();
    }

    function setKind(index, kind) {
        if (!state.rows[index]) return;
        state.rows[index] = cleanRow({ ...state.rows[index], kind });
        render();
    }

    function setGentle(index, on) {
        if (!state.rows[index]) return;
        state.rows[index] = cleanRow({ ...state.rows[index], gentle: !!on });
        render();
    }

    async function save() {
        const { ok, data } = await Omnia.api.put(PATH, { networks: payload(state.rows) }, { withStatus: true });
        if (ok && data) {
            state.rows = (data.networks || []).map(cleanRow);
            state.message = t('sensitive_networks.saved', { count: state.rows.length });
            state.error = '';
        } else {
            // the rows stay as typed, so they can be corrected
            state.error = t(ERROR_KEYS[(data && data.code) || ''] || 'sensitive_networks.error.generic', { max: state.max });
            state.message = '';
        }
        render();
    }

    Omnia.sensitiveNetworks = { mount, save, addRow, removeRow, setNetwork, setKind, setGentle, cleanRow, payload, html, state };
})(window);
