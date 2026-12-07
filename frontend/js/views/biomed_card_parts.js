// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia hospital structure (session 19b B): the network cards and the maintenance of the
// biomedical card (biomed_card.js), as Omnia.biomed.parts.
// POST /api/biomed/assets/:id/nics, PUT/DELETE /api/biomed/nics/:id,
// POST /api/biomed/assets/:id/maintenance, PUT/DELETE /api/biomed/maintenance/:id.
// A maintenance due within 7 days is amber, an overdue one red. Every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    const Omnia = window.Omnia;
    Omnia.biomed = Omnia.biomed || {};

    const ui = () => Omnia.biomed.ui;
    const esc = value => ui().esc(value);
    const NIC_FIELDS = ['ip', 'mac', 'connection', 'ssid', 'vlan', 'switch_port', 'protocol', 'protocol_other', 'service_port'];
    // literal key tables
    const CONNECTION_KEYS = { lan: 'biomed.connection.lan', wifi: 'biomed.connection.wifi' };
    const PROTOCOL_KEYS = { '': 'biomed.protocol.none', dicom: 'biomed.protocol.dicom', hl7: 'biomed.protocol.hl7', mqtt: 'biomed.protocol.mqtt', fhir: 'biomed.protocol.fhir', other: 'biomed.protocol.other' };
    const parts = { nicEditing: null, busy: false };

    function options(table, selected) {
        return Object.keys(table).map(k => `<option value="${esc(k)}" ${k === String(selected || '') ? 'selected' : ''}>${esc(t(table[k]))}</option>`).join('');
    }

    function protocolText(n) {
        if (n.protocol === 'other') return n.protocol_other || t(PROTOCOL_KEYS.other);
        return t(PROTOCOL_KEYS[n.protocol] || PROTOCOL_KEYS['']);
    }

    function nicRow(n, editable) {
        const actions = editable
            ? `<button type="button" class="btn" data-on-click="Omnia.biomed.parts.editNic" data-args="${esc(JSON.stringify([n.id]))}">${esc(t('biomed.nic.edit'))}</button>
               <button type="button" class="btn btn-danger" data-on-click="Omnia.biomed.parts.removeNic" data-args="${esc(JSON.stringify([n.id]))}">${esc(t('biomed.nic.delete'))}</button>`
            : '';
        const vlan = n.vlan === null || n.vlan === undefined ? '' : n.vlan;
        const port = n.service_port === null || n.service_port === undefined ? '' : n.service_port;
        return `<tr>
            <td><code>${esc(n.ip)}</code></td><td><code>${esc(n.mac)}</code></td>
            <td>${esc(t(CONNECTION_KEYS[n.connection] || CONNECTION_KEYS.lan))}${n.ssid ? ` · ${esc(n.ssid)}` : ''}</td>
            <td>${esc(vlan)}</td><td>${esc(n.switch_port)}</td><td>${esc(protocolText(n))}</td><td>${esc(port)}</td>
            <td>${actions}</td>
        </tr>`;
    }

    function nicInput(name, labelKey, value, extra) {
        return `<label class="biomed-field"><span>${esc(t(labelKey))}</span>
            <input type="text" id="biomed-nic-${esc(name)}" autocomplete="off" spellcheck="false" ${extra || 'maxlength="200"'} value="${esc(value)}"></label>`;
    }

    function nicForm(n) {
        const v = n || {};
        const label = n ? t('biomed.nic.save') : t('biomed.nic.add');
        return `<div class="biomed-subform">
            <div class="biomed-grid">
                ${nicInput('ip', 'biomed.nic.ip', v.ip)}
                ${nicInput('mac', 'biomed.nic.mac', v.mac)}
                <label class="biomed-field"><span>${esc(t('biomed.nic.connection'))}</span><select id="biomed-nic-connection">${options(CONNECTION_KEYS, v.connection || 'lan')}</select></label>
                ${nicInput('ssid', 'biomed.nic.ssid', v.ssid)}
                ${nicInput('vlan', 'biomed.nic.vlan', v.vlan, 'inputmode="numeric" maxlength="4"')}
                ${nicInput('switch_port', 'biomed.nic.switch_port', v.switch_port)}
                <label class="biomed-field"><span>${esc(t('biomed.nic.protocol'))}</span><select id="biomed-nic-protocol">${options(PROTOCOL_KEYS, v.protocol || '')}</select></label>
                ${nicInput('protocol_other', 'biomed.nic.protocol_other', v.protocol_other)}
                ${nicInput('service_port', 'biomed.nic.service_port', v.service_port, 'inputmode="numeric" maxlength="5"')}
            </div>
            <p class="biomed-bad" id="biomed-nic-error" role="alert"></p>
            <button type="button" class="btn" data-on-click="Omnia.biomed.parts.saveNic">${esc(label)}</button>
        </div>`;
    }

    function nicsHtml(p) {
        const editable = ui().canEdit();
        const nics = Array.isArray(p.nics) ? p.nics : [];
        const head = ['biomed.nic.ip', 'biomed.nic.mac', 'biomed.nic.connection', 'biomed.nic.vlan', 'biomed.nic.switch_port', 'biomed.nic.protocol', 'biomed.nic.service_port']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const table = nics.length
            ? `<div class="biomed-table-wrap"><table class="biomed-table"><thead><tr>${head}<th></th></tr></thead><tbody>${nics.map(n => nicRow(n, editable)).join('')}</tbody></table></div>`
            : `<p class="biomed-muted">${esc(t('biomed.nic.empty'))}</p>`;
        let form = '';
        if (!p.id) form = `<p class="biomed-muted">${esc(t('biomed.nic.save_first'))}</p>`;
        else if (editable) form = nicForm(nics.find(n => n.id === parts.nicEditing));
        return `<h4>${esc(t('biomed.nic.title'))}</h4>${table}${form}`;
    }

    function maintenanceRow(m, editable) {
        const state = m.done_at ? 'done' : ui().dueState(m.due_date);
        const when = m.done_at ? t('biomed.maint.done_on', { date: String(m.done_at) }) : (state === 'overdue' ? t('biomed.maint.overdue') : (state === 'soon' ? t('biomed.maint.soon') : ''));
        const kind = Omnia.biomed.calendar.MAINT_KEYS[m.kind] || Omnia.biomed.calendar.MAINT_KEYS.preventive;
        const actions = editable
            ? `${m.done_at ? '' : `<button type="button" class="btn" data-on-click="Omnia.biomed.parts.markDone" data-args="${esc(JSON.stringify([m.id]))}">${esc(t('biomed.maint.mark_done'))}</button>`}
               <button type="button" class="btn btn-danger" data-on-click="Omnia.biomed.parts.removeMaintenance" data-args="${esc(JSON.stringify([m.id]))}">${esc(t('biomed.maint.delete'))}</button>`
            : '';
        return `<li class="biomed-maint biomed-maint-${esc(state || 'later')}">
            <span class="biomed-due ${state && state !== 'done' ? 'biomed-due-' + state : ''}">${esc(m.due_date)}</span>
            <strong>${esc(t(kind))}</strong> <span class="biomed-muted">${esc(when)}</span>
            ${m.notes ? `<div class="biomed-muted">${esc(m.notes)}</div>` : ''}
            <span class="biomed-maint-actions">${actions}</span>
        </li>`;
    }

    function maintenanceHtml(p) {
        const editable = ui().canEdit();
        const entries = Array.isArray(p.maintenance) ? p.maintenance : [];
        const list = entries.length ? `<ul class="biomed-maint-list">${entries.map(m => maintenanceRow(m, editable)).join('')}</ul>` : `<p class="biomed-muted">${esc(t('biomed.maint.empty'))}</p>`;
        let form = '';
        if (!p.id) form = `<p class="biomed-muted">${esc(t('biomed.nic.save_first'))}</p>`;
        else if (editable) {
            const kinds = Omnia.biomed.calendar.MAINT_KEYS;
            form = `<div class="biomed-subform"><div class="biomed-grid">
                <label class="biomed-field"><span>${esc(t('biomed.maint.kind'))}</span><select id="biomed-maint-kind">${options(kinds, 'preventive')}</select></label>
                <label class="biomed-field"><span>${esc(t('biomed.maint.due'))}</span><input type="date" id="biomed-maint-due"></label>
                <label class="biomed-field"><span>${esc(t('biomed.maint.notes'))}</span><input type="text" id="biomed-maint-notes" maxlength="4000" autocomplete="off"></label>
            </div>
            <p class="biomed-bad" id="biomed-maint-error" role="alert"></p>
            <button type="button" class="btn" data-on-click="Omnia.biomed.parts.addMaintenance">${esc(t('biomed.maint.add'))}</button></div>`;
        }
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.maintenance'))}</legend>${list}${form}
            <p class="biomed-muted">${esc(t('biomed.maint.calendar_note'))}</p></fieldset>`;
    }

    // ---------- actions ----------

    function field(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '').trim() : '';
    }

    function showError(id, body) {
        const el = document.getElementById(id);
        if (el) el.textContent = Omnia.biomed.card.errorText(body);
    }

    async function run(request, errorId) {
        if (parts.busy) return false;
        parts.busy = true;
        try {
            const res = await request().catch(() => ({ ok: false, status: 0, data: {} }));
            if (!res.ok) {
                if (res.status !== 403) showError(errorId, res.data);
                return false;
            }
            await Omnia.biomed.card.reload();
            Omnia.biomed.list.changed();
            return true;
        } finally {
            parts.busy = false;
        }
    }

    function productId() {
        const p = Omnia.biomed.card.current();
        return p && p.id ? p.id : null;
    }

    async function saveNic() {
        const id = productId();
        if (!id) return;
        const body = {};
        NIC_FIELDS.forEach(k => { body[k] = field('biomed-nic-' + k); });
        const editing = parts.nicEditing;
        const ok = await run(() => editing
            ? Omnia.api.put(`/api/biomed/nics/${encodeURIComponent(editing)}`, body, { withStatus: true })
            : Omnia.api.post(`/api/biomed/assets/${encodeURIComponent(id)}/nics`, body, { withStatus: true }), 'biomed-nic-error');
        if (ok) parts.nicEditing = null;
    }

    async function editNic(nicId) {
        parts.nicEditing = nicId;
        const p = Omnia.biomed.card.current();
        const slot = document.getElementById('biomed-nics-slot');
        if (p && slot) slot.innerHTML = nicsHtml(p);
    }

    async function removeNic(nicId) {
        if (!(await window.showConfirmDialog({ message: t('biomed.nic.delete_confirm'), variant: 'danger' }))) return;
        parts.nicEditing = null;
        await run(() => Omnia.api.delete(`/api/biomed/nics/${encodeURIComponent(nicId)}`, undefined, { withStatus: true }), 'biomed-nic-error');
    }

    async function addMaintenance() {
        const id = productId();
        if (!id) return;
        const body = { kind: field('biomed-maint-kind'), due_date: field('biomed-maint-due'), notes: field('biomed-maint-notes') };
        await run(() => Omnia.api.post(`/api/biomed/assets/${encodeURIComponent(id)}/maintenance`, body, { withStatus: true }), 'biomed-maint-error');
    }

    async function markDone(entryId) {
        const p = Omnia.biomed.card.current();
        const m = p && Array.isArray(p.maintenance) ? p.maintenance.find(x => x.id === entryId) : null;
        if (!m) return;
        const body = { kind: m.kind, due_date: m.due_date, notes: m.notes || '', done_at: ui().localDate(new Date()) };
        await run(() => Omnia.api.put(`/api/biomed/maintenance/${encodeURIComponent(entryId)}`, body, { withStatus: true }), 'biomed-maint-error');
    }

    async function removeMaintenance(entryId) {
        if (!(await window.showConfirmDialog({ message: t('biomed.maint.delete_confirm'), variant: 'danger' }))) return;
        await run(() => Omnia.api.delete(`/api/biomed/maintenance/${encodeURIComponent(entryId)}`, undefined, { withStatus: true }), 'biomed-maint-error');
    }

    Omnia.biomed.parts = { nicsHtml, maintenanceHtml, saveNic, editNic, removeNic, addMaintenance, markDone, removeMaintenance };
})(window);
