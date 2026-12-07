// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: OT inventory ("Macchinari industriali (OT)"; smart devices have their own page)
// PLCs, drives, HMIs and OPC UA servers recognised passively (flows on Modbus/TCP 502,
// Siemens S7 102, OPC UA 4840, EtherNet/IP 44818/2222, industrial vendors in the LAN scan).
// Omnia never sends anything to these machines. Admins edit name, brand, model, firmware, notes
// and the "confirmed" mark (GET/PUT/DELETE /api/ot/assets, POST /api/ot/refresh). Every user
// can open a machine's vulnerabilities (session 19e, ot_vulns.js: GET /api/ot/assets/:id/vulns).
// Every value may come from a device: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.ot = Omnia.ot || {};
    const FIELDS = ['name', 'brand', 'model', 'firmware', 'notes'];
    // literal keys, so the unused-key check sees them
    const FIELD_LABELS = { name: 'ot.field.name', brand: 'ot.field.brand', model: 'ot.field.model', firmware: 'ot.field.firmware', notes: 'ot.field.notes' };
    const PROTOCOL_NAMES = { modbus_tcp: 'Modbus/TCP', s7comm: 'Siemens S7', opc_ua: 'OPC UA', ethernet_ip: 'EtherNet/IP' };

    const state = { root: null, assets: [], maxRows: 0, loading: false, error: false, editing: null, open: null, busy: false, seq: 0 };
    const esc = (value) => escapeHTML(value);

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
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

    function bytes(value) {
        return typeof Omnia.flows === 'object' && typeof Omnia.flows.formatBytes === 'function'
            ? Omnia.flows.formatBytes(value)
            : String(Number(value) || 0);
    }

    function protocolBadges(list) {
        const items = Array.isArray(list) ? list : [];
        if (!items.length) return '';
        return items.map(p => `<span class="flows-badge flows-badge-ot">${esc(PROTOCOL_NAMES[p] || p)}</span>`).join(' ');
    }

    function renderEditRow(asset) {
        const inputs = FIELDS.map(field => {
            const value = asset[field] || '';
            const control = field === 'notes'
                ? `<textarea id="ot-edit-${esc(field)}" rows="2" maxlength="1000" spellcheck="false">${esc(value)}</textarea>`
                : `<input type="text" id="ot-edit-${esc(field)}" maxlength="128" spellcheck="false" autocomplete="off" value="${esc(value)}">`;
            return `<label class="ot-edit-field"><span>${esc(t(FIELD_LABELS[field]))}</span>${control}</label>`;
        }).join('');
        return `
            <tr class="ot-edit-row">
                <td colspan="8">
                    <div class="ot-edit">
                        ${inputs}
                        <label class="flows-switch">
                            <input type="checkbox" id="ot-edit-confirmed" ${asset.confirmed ? 'checked' : ''}>
                            <span>${esc(t('ot.field.confirmed'))}</span>
                        </label>
                        <div class="ot-edit-buttons">
                            <button type="button" class="btn primary" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.ot.save" data-args='[${Number(asset.id)}]'>${esc(t('ot.save'))}</button>
                            <button type="button" class="btn" data-on-click="Omnia.ot.cancel">${esc(t('ot.cancel'))}</button>
                        </div>
                    </div>
                </td>
            </tr>`;
    }

    function renderRow(asset) {
        const rowId = Number(asset.id);
        const role = asset.role === 'device' ? 'device' : 'client';
        const roleLabel = role === 'device' ? t('ot.role.device') : t('ot.role.client');
        const sourceKey = { scan: 'ot.source.scan', iot: 'ot.source.iot', triage: 'ot.source.triage' }[asset.source] || 'ot.source.flow';
        const sourceLabel = t(sourceKey);
        const identity = [asset.brand, asset.model].filter(Boolean).join(' · ');
        const open = state.open === rowId;
        const vulns = `<button type="button" class="btn" aria-expanded="${open ? 'true' : 'false'}" data-on-click="Omnia.ot.toggleVulns" data-args='[${rowId}]'>${esc(t('ot_vulns.button'))}</button>`;
        const buttons = vulns + (isAdmin() ? `
            <button type="button" class="btn" data-on-click="Omnia.ot.edit" data-args='[${rowId}]'>${esc(t('ot.edit'))}</button>
            <button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.ot.remove" data-args='[${rowId}]'>${esc(t('ot.delete'))}</button>` : '');
        const row = `
            <tr>
                <td class="flows-ip">${esc(asset.ip)}<br><small>${esc(asset.mac || '')}</small></td>
                <td>${esc(asset.name || '')}${asset.confirmed ? ` <span class="flows-badge flows-badge-on">${esc(t('ot.confirmed'))}</span>` : ''}</td>
                <td><span class="flows-badge flows-badge-${esc(role)}">${esc(roleLabel)}</span></td>
                <td>${protocolBadges(asset.protocols)}</td>
                <td>${esc(identity)}<br><small>${esc(asset.firmware || '')}</small></td>
                <td>${esc(sourceLabel)}</td>
                <td>${esc(formatTime(asset.last_seen))}<br><small>${esc(bytes(asset.bytes))}</small></td>
                <td class="ot-buttons">${buttons}</td>
            </tr>`;
        const edited = state.editing === rowId ? row + renderEditRow(asset) : row;
        return open ? edited + `<tr class="ot-vulns-row"><td colspan="8"><div id="ot-vulns-slot"></div></td></tr>` : edited;
    }

    function renderBody() {
        if (state.error) {
            return `<div class="flows-state" role="alert">
                <p>${esc(t('ot.error.load'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.ot.reload">${esc(t('flows.retry'))}</button>
            </div>`;
        }
        if (state.loading && !state.assets.length) return `<div class="flows-state">${esc(t('loading'))}</div>`;
        if (!state.assets.length) {
            return `<p class="flows-empty">${esc(t('ot.empty'))} ${trafficLink()}</p>
                <p class="flows-empty">${esc(t('ot.empty_smart_hint'))} ${smartLink()}</p>`;
        }
        return `
            <div class="flows-table-wrap">
                <table class="flows-table ot-table">
                    <thead><tr>
                        <th>${esc(t('ot.column.address'))}</th>
                        <th>${esc(t('ot.column.name'))}</th>
                        <th>${esc(t('ot.column.role'))}</th>
                        <th>${esc(t('ot.column.protocols'))}</th>
                        <th>${esc(t('ot.column.identity'))}</th>
                        <th>${esc(t('ot.column.source'))}</th>
                        <th>${esc(t('ot.column.last_seen'))}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${state.assets.map(renderRow).join('')}</tbody>
                </table>
            </div>
            <p class="flows-note">${esc(t('ot.count', { n: state.assets.length, max: state.maxRows }))}</p>`;
    }

    // TVs, streaming sticks and cameras are on the smart devices (IoT) page, not here
    function smartLink() {
        const args = esc(JSON.stringify(['dispositivi-smart', t('iot.title')]));
        return `<button type="button" class="vuln-link" data-on-click="loadView" data-args="${args}">${esc(t('ot.scope_link'))}</button>`;
    }

    // the page where the flow reception is switched on
    function trafficLink() {
        const args = esc(JSON.stringify(['traffico', t('flows.title')]));
        return `<button type="button" class="vuln-link" data-on-click="loadView" data-args="${args}">${esc(t('infra.metrics.open_traffic'))}</button>`;
    }

    function render() {
        const root = state.root;
        if (!root || !root.isConnected) return;
        const refresh = isAdmin()
            ? `<button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.ot.refreshFromScan">${esc(t('ot.refresh_scan'))}</button>`
            : '';
        root.innerHTML = `
            <div class="flows-view">
                <div class="flows-header">
                    <h2>${esc(t('ot.title'))}</h2>
                    <p class="iot-scope-hint">${esc(t('ot.scope_hint'))} ${smartLink()}</p>
                    <p class="flows-subtitle">${esc(t('ot.subtitle'))}</p>
                    <p class="flows-note">${esc(t('ot.read_only_note'))}</p>
                </div>
                <div class="flows-toolbar">
                    <button type="button" class="btn" data-on-click="Omnia.ot.reload">${esc(t('flows.refresh'))}</button>
                    ${refresh}
                </div>
                <section class="glass-panel flows-section">${renderBody()}</section>
            </div>`;
        const slot = root.querySelector('#ot-vulns-slot');
        if (slot && Omnia.ot.vulns) Omnia.ot.vulns.render(slot, state.open);
    }

    function toggleVulns(id) {
        const assetId = Number(id);
        state.open = state.open === assetId ? null : assetId;
        render();
    }

    async function reload() {
        const seq = ++state.seq;
        state.loading = true;
        state.error = false;
        render();
        try {
            const body = await Omnia.api.get('/api/ot/assets');
            if (seq !== state.seq) return;
            state.assets = Array.isArray((body || {}).assets) ? body.assets : [];
            state.maxRows = Number((body || {}).max_rows) || 0;
        } catch (e) {
            if (seq !== state.seq) return;
            console.error('OT inventory: loading failed', e);
            state.error = true;
        }
        state.loading = false;
        render();
    }

    function edit(id) {
        state.editing = Number(id);
        render();
    }

    function cancel() {
        state.editing = null;
        render();
    }

    function readEdit() {
        const body = {};
        FIELDS.forEach(field => {
            const el = document.getElementById('ot-edit-' + field);
            if (el) body[field] = String(el.value || '');
        });
        const confirmed = document.getElementById('ot-edit-confirmed');
        if (confirmed) body.confirmed = !!confirmed.checked;
        return body;
    }

    async function save(id) {
        const assetId = Number(id);
        if (state.busy || !Number.isInteger(assetId)) return;
        state.busy = true;
        try {
            const fresh = await Omnia.api.put('/api/ot/assets/' + assetId, readEdit());
            state.assets = state.assets.map(a => (Number(a.id) === assetId ? fresh : a));
            state.editing = null;
            showToast(t('ot.saved'), 'success');
        } catch (e) {
            if (!e || e.status !== 403) showToast(t('ot.error.save'), 'error', 5000);
        }
        state.busy = false;
        render();
    }

    async function remove(id) {
        const assetId = Number(id);
        const asset = state.assets.find(a => Number(a.id) === assetId);
        if (state.busy || !asset) return;
        const ok = await window.showConfirmDialog({
            title: t('ot.delete_title'),
            message: t('ot.delete_message', { ip: asset.ip }),
            confirmText: t('ot.delete'),
            variant: 'warning',
            icon: '🗑️'
        });
        if (!ok) return;
        state.busy = true;
        try {
            await Omnia.api.delete('/api/ot/assets/' + assetId);
            state.assets = state.assets.filter(a => Number(a.id) !== assetId);
            if (state.open === assetId) state.open = null;
            showToast(t('ot.deleted'), 'success');
        } catch (e) {
            if (!e || e.status !== 403) showToast(t('ot.error.save'), 'error', 5000);
        }
        state.busy = false;
        render();
    }

    async function refreshFromScan() {
        if (state.busy) return;
        state.busy = true;
        render();
        try {
            const body = await Omnia.api.post('/api/ot/refresh');
            showToast(t('ot.refreshed', { n: Number((body || {}).added) || 0 }), 'success');
        } catch (e) {
            if (!e || e.status !== 403) showToast(t('ot.error.save'), 'error', 5000);
        }
        state.busy = false;
        await reload();
    }

    async function renderOtInventoryView(container) {
        state.root = container;
        state.editing = null;
        state.open = null;
        state.assets = [];
        await reload();
    }

    Object.assign(Omnia.ot, { reload, edit, cancel, save, remove, refreshFromScan, toggleVulns });
    window.renderOtInventoryView = renderOtInventoryView;
})();
