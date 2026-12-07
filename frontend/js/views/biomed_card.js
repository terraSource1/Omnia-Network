// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia hospital structure (session 19b B): the biomedical card, in the shared modal
// (#modal-overlay / #modal-content-area).
//  - Omnia.biomed.card.open(id): an existing product (GET /api/biomed/assets/:id)
//  - Omnia.biomed.card.openNew(defaults): a new one, defaults {hardware_id, sector_id, room_id, name}
// Sections: identity (name suggestions from the hospital equipment catalogue, when part A serves
// it), location, network (the device it is, or "manual — not monitored"; network cards; OS and
// firmware always editable), communication module, "connected through", maintenance,
// vulnerabilities (part C's Omnia.biomed.vulns.render when present) and notes. A text next to
// vendor, model, version and module says why they matter; the missing ones are highlighted.
// Network cards and maintenance: biomed_card_parts.js. Writes need the Manager level (the
// server checks it); other users see the card read only. Every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';
    const Omnia = window.Omnia;
    Omnia.biomed = Omnia.biomed || {};

    const ui = () => Omnia.biomed.ui;
    const esc = value => ui().esc(value);
    const FIELDS = ['name', 'vendor', 'model', 'serial', 'udi', 'emdn', 'gmdn', 'civab', 'status', 'hardware_id', 'sector_id', 'room_id',
        'os', 'firmware', 'comm_vendor', 'comm_model', 'comm_firmware', 'connected_via_id', 'connected_via', 'notes'];
    // what the vulnerability check needs; the module's version only once a module is named
    const CHECKED = { vendor: 'biomed.field.vendor', model: 'biomed.field.model', firmware: 'biomed.field.firmware', comm_firmware: 'biomed.field.comm_firmware' };
    // literal key table of the server's refusal codes
    const ERRORS = {
        bad_json: 'biomed.error.bad_json', name_required: 'biomed.error.name_required', too_long: 'biomed.error.too_long', bad_text: 'biomed.error.bad_text',
        bad_status: 'biomed.error.bad_status', bad_id: 'biomed.error.bad_id', hardware_not_found: 'biomed.error.hardware_not_found',
        hardware_taken: 'biomed.error.hardware_taken', via_not_found: 'biomed.error.via_not_found', via_cycle: 'biomed.error.via_cycle',
        sector_not_found: 'biomed.error.sector_not_found', room_not_found: 'biomed.error.room_not_found', room_mismatch: 'biomed.error.room_mismatch',
        out_of_scope: 'biomed.error.out_of_scope', bad_ip: 'biomed.error.bad_ip', bad_mac: 'biomed.error.bad_mac', bad_connection: 'biomed.error.bad_connection',
        bad_vlan: 'biomed.error.bad_vlan', bad_port: 'biomed.error.bad_port', bad_protocol: 'biomed.error.bad_protocol', bad_kind: 'biomed.error.bad_kind',
        bad_date: 'biomed.error.bad_date', limit_reached: 'biomed.error.limit_reached', not_found: 'biomed.error.not_found'
    };

    const card = { product: null, sectors: [], rooms: [], devices: [], products: [], catalogue: [], saving: false };

    function errorText(body) {
        const code = body && body.code;
        return t(ERRORS[code] || 'biomed.error.generic');
    }

    function asList(data, key) {
        if (Array.isArray(data)) return data;
        return data && Array.isArray(data[key]) ? data[key] : [];
    }

    function modal() {
        return { overlay: document.getElementById('modal-overlay'), content: document.getElementById('modal-content-area') };
    }

    // ---------- missing fields of the vulnerability check ----------

    function missingFields(p) {
        const missing = ['vendor', 'model', 'firmware'].filter(k => !String(p[k] || '').trim());
        if ((String(p.comm_vendor || '').trim() || String(p.comm_model || '').trim()) && !String(p.comm_firmware || '').trim()) missing.push('comm_firmware');
        return missing;
    }

    function hintHtml(p) {
        const missing = missingFields(p);
        const list = missing.length
            ? `<p class="biomed-hint-missing">${esc(t('biomed.vuln_hint.missing', { fields: missing.map(k => t(CHECKED[k])).join(', ') }))}</p>`
            : '';
        const probable = missing.includes('firmware') ? `<p class="biomed-hint-probable">${esc(t('biomed.vuln_hint.probable'))}</p>` : '';
        return `<p>${esc(t('biomed.vuln_hint.text'))}</p>${list}${probable}`;
    }

    // ---------- fields ----------

    function input(name, labelKey, value, opts) {
        const o = opts || {};
        const missing = o.missing ? ' biomed-missing' : '';
        const list = o.list ? `list="${esc(o.list)}"` : '';
        const watch = o.watch ? 'data-on-input="Omnia.biomed.card.refreshHints"' : '';
        return `<label class="biomed-field"><span>${esc(t(labelKey))}</span>
            <input type="text" id="biomed-f-${esc(name)}" class="${missing}" maxlength="${Number(o.max || 200)}" autocomplete="off" spellcheck="false" ${list} ${watch} value="${esc(value)}"></label>`;
    }

    function select(name, labelKey, items, selected, extra) {
        const opts = items.map(i => `<option value="${esc(i.value)}" ${String(i.value) === String(selected === null || selected === undefined ? '' : selected) ? 'selected' : ''}>${esc(i.label)}</option>`).join('');
        return `<label class="biomed-field"><span>${esc(t(labelKey))}</span><select id="biomed-f-${esc(name)}" ${extra || ''}>${opts}</select></label>`;
    }

    function identityHtml(p, missing) {
        const statuses = Object.keys(ui().STATUS_KEYS).map(k => ({ value: k, label: t(ui().STATUS_KEYS[k]) }));
        const catalogue = card.catalogue.map(name => `<option value="${esc(name)}"></option>`).join('');
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.identity'))}</legend>
            <datalist id="biomed-catalogue">${catalogue}</datalist>
            <div class="biomed-grid">
                ${input('name', 'biomed.field.name', p.name, { max: 120, list: 'biomed-catalogue' })}
                ${input('vendor', 'biomed.field.vendor', p.vendor, { missing: missing.includes('vendor'), watch: true })}
                ${input('model', 'biomed.field.model', p.model, { missing: missing.includes('model'), watch: true })}
                ${input('serial', 'biomed.field.serial', p.serial)}
                ${input('udi', 'biomed.field.udi', p.udi)}
                ${input('emdn', 'biomed.field.emdn', p.emdn)}
                ${input('gmdn', 'biomed.field.gmdn', p.gmdn)}
                ${input('civab', 'biomed.field.civab', p.civab)}
                ${select('status', 'biomed.field.status', statuses, p.status || 'active')}
            </div>
            <p class="biomed-muted">${esc(t('biomed.field.name_hint'))}</p>
        </fieldset>`;
    }

    function locationHtml(p) {
        const sectors = [{ value: '', label: t('biomed.no_department') }].concat(card.sectors.map(s => ({ value: s.ID, label: s.Nome })));
        const rooms = [{ value: '', label: t('biomed.no_room') }].concat(card.rooms.map(r => ({ value: r.id, label: r.name })));
        const follows = p.hardware_id ? `<p class="biomed-muted">${esc(t('biomed.location.follows_device'))}</p>` : '';
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.location'))}</legend>
            <div class="biomed-grid">
                ${select('sector_id', 'biomed.field.department', sectors, p.sector_id, 'data-on-change="Omnia.biomed.card.sectorChanged" data-args=\'["$value"]\'')}
                ${select('room_id', 'biomed.field.room', rooms, p.room_id)}
            </div>${follows}
        </fieldset>`;
    }

    function deviceHtml(p) {
        if (p.hardware_id && p.device) {
            const state = p.device.online ? t('biomed.device.online') : t('biomed.device.offline');
            return `<p class="biomed-device"><code>${esc(p.device.ip)}</code> <code>${esc(p.device.mac)}</code>
                <span class="biomed-net ${p.device.online ? 'biomed-net-on' : 'biomed-net-off'}">${esc(state)}</span></p>`;
        }
        if (p.hardware_id) return `<p class="biomed-bad">${esc(t('biomed.device.missing'))}</p>`;
        return `<p class="biomed-manual-note" role="note"><strong>${esc(t('biomed.kind.manual'))}</strong> ${esc(t('biomed.network.manual_note'))}</p>`;
    }

    function networkHtml(p, missing) {
        // a device has at most one card: the ones other cards already hold are left out
        const taken = new Set(card.products.filter(o => o.id !== p.id && o.hardware_id).map(o => String(o.hardware_id)));
        const free = card.devices.filter(d => !taken.has(String(d.ID)));
        const devices = [{ value: '', label: t('biomed.field.device_none') }].concat(free.map(d => ({
            value: d.ID, label: `${d.Nome || ''} — ${d.IP_Address || ''}`
        })));
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.network'))}</legend>
            ${select('hardware_id', 'biomed.field.device', devices, p.hardware_id)}
            ${deviceHtml(p)}
            <div id="biomed-nics-slot">${Omnia.biomed.parts.nicsHtml(p)}</div>
            <div class="biomed-grid">
                ${input('os', 'biomed.field.os', p.os)}
                ${input('firmware', 'biomed.field.firmware', p.firmware, { missing: missing.includes('firmware'), watch: true })}
            </div>
            <p class="biomed-muted">${esc(t('biomed.network.os_firmware_note'))}</p>
        </fieldset>`;
    }

    function commHtml(p, missing) {
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.comm'))}</legend>
            <div class="biomed-grid">
                ${input('comm_vendor', 'biomed.field.comm_vendor', p.comm_vendor, { watch: true })}
                ${input('comm_model', 'biomed.field.comm_model', p.comm_model, { watch: true })}
                ${input('comm_firmware', 'biomed.field.comm_firmware', p.comm_firmware, { missing: missing.includes('comm_firmware'), watch: true })}
            </div>
        </fieldset>`;
    }

    function viaHtml(p) {
        const others = card.products.filter(o => o.id !== p.id).map(o => ({ value: o.id, label: o.name }));
        const items = [{ value: '', label: t('biomed.field.via_none') }].concat(others);
        return `<fieldset class="biomed-group"><legend>${esc(t('biomed.section.via'))}</legend>
            <div class="biomed-grid">
                ${select('connected_via_id', 'biomed.field.via_product', items, p.connected_via_id)}
                ${input('connected_via', 'biomed.field.via_text', p.connected_via)}
            </div>
        </fieldset>`;
    }

    function cardHtml(p) {
        const missing = missingFields(p);
        const editable = ui().canEdit();
        const title = p.id ? t('biomed.card.title_edit', { name: String(p.name || '') }) : t('biomed.card.title_new');
        const remove = p.id && editable ? `<button type="button" class="btn btn-danger" data-on-click="Omnia.biomed.card.remove">${esc(t('biomed.delete'))}</button>` : '';
        const save = editable ? `<button type="submit" class="btn btn-primary" id="biomed-f-save">${esc(t('biomed.save'))}</button>` : '';
        const readOnly = editable ? '' : `<p class="biomed-muted" role="note">${esc(t('biomed.read_only'))}</p>`;
        return `<div class="biomed-card" role="dialog" aria-modal="true" aria-labelledby="biomed-card-title">
            <div class="biomed-card-head">
                <h3 id="biomed-card-title">🩺 ${esc(title)}</h3>
                <button type="button" class="btn" data-on-click="Omnia.biomed.card.close">${esc(t('biomed.card.close'))}</button>
            </div>
            ${readOnly}
            <form id="biomed-card-form" data-on-submit="Omnia.biomed.card.save" data-prevent="1" autocomplete="off">
                <fieldset class="biomed-plain" ${editable ? '' : 'disabled'}>
                    <div class="biomed-hint" id="biomed-hint" aria-live="polite">${hintHtml(p)}</div>
                    ${identityHtml(p, missing)}
                    ${locationHtml(p)}
                    ${networkHtml(p, missing)}
                    ${commHtml(p, missing)}
                    ${viaHtml(p)}
                    <fieldset class="biomed-group"><legend>${esc(t('biomed.section.notes'))}</legend>
                        <textarea id="biomed-f-notes" rows="3" maxlength="4000" aria-label="${esc(t('biomed.field.notes'))}">${esc(p.notes)}</textarea>
                    </fieldset>
                    <p class="biomed-bad" id="biomed-f-error" role="alert"></p>
                    <div class="biomed-actions">${save}${remove}
                        <button type="button" class="btn" data-on-click="Omnia.biomed.card.close">${esc(t('biomed.cancel'))}</button></div>
                </fieldset>
            </form>
            <div id="biomed-maint-slot">${Omnia.biomed.parts.maintenanceHtml(p)}</div>
            <fieldset class="biomed-group"><legend>${esc(t('biomed.section.vulns'))}</legend><div id="biomed-vulns-slot"></div></fieldset>
        </div>`;
    }

    function mountVulns(p) {
        const slot = document.getElementById('biomed-vulns-slot');
        if (!slot) return;
        if (!p.id) {
            slot.innerHTML = `<p class="biomed-muted">${esc(t('biomed.vuln_hint.save_first'))}</p>`;
        } else if (Omnia.biomed.vulns && typeof Omnia.biomed.vulns.render === 'function') {
            Omnia.biomed.vulns.render(slot, p.id);
        } else {
            slot.innerHTML = `<p class="biomed-muted">${esc(t('biomed.vuln_hint.unavailable'))}</p>`;
        }
    }

    function show(p) {
        card.product = p;
        const { overlay, content } = modal();
        if (!overlay || !content) return;
        content.innerHTML = cardHtml(p);
        overlay.style.display = 'flex';
        mountVulns(p);
    }

    // ---------- options ----------

    async function loadRooms(sectorId) {
        card.rooms = [];
        if (!sectorId) return;
        // rooms of a department: part A's route; without it the card has no room choice
        const data = await Omnia.api.get(`/api/fleet/sectors/${encodeURIComponent(sectorId)}/rooms`, { orNull: true }).catch(() => null);
        card.rooms = asList(data, 'rooms');
    }

    async function loadCatalogue() {
        if (card.catalogue.length) return;
        const lang = String(window.currentLang || 'it').slice(0, 2).toLowerCase();
        const data = await Omnia.api.get(`/api/fleet/vertical-presets/hospital/template?lang=${encodeURIComponent(lang)}`, { orNull: true }).catch(() => null);
        card.catalogue = asList(data, 'equipment')
            .map(e => (e && (e.name || (e.names && (e.names[lang] || e.names.en)) || e.key)) || '')
            .filter(name => typeof name === 'string' && name);
    }

    async function loadOptions(p) {
        const [sectors, products, devices] = await Promise.all([
            Omnia.api.get('/api/fleet/sectors', { orNull: true }).catch(() => null),
            Omnia.api.get('/api/biomed/assets', { orNull: true }).catch(() => null),
            ui().canEdit() ? Omnia.api.get('/api/it-assets/devices', { orNull: true }).catch(() => null) : Promise.resolve(null),
            loadRooms(p.sector_id),
            loadCatalogue()
        ]);
        card.sectors = asList(sectors, 'sectors');
        card.products = asList(products, 'items');
        card.devices = asList(devices, 'devices');
    }

    function loading() {
        const { overlay, content } = modal();
        if (!overlay || !content) return;
        content.innerHTML = `<div class="biomed-card"><p class="biomed-muted">${esc(t('loading'))}</p></div>`;
        overlay.style.display = 'flex';
    }

    async function open(id) {
        loading();
        let res;
        try {
            res = await Omnia.api.get(`/api/biomed/assets/${encodeURIComponent(id)}`, { withStatus: true });
        } catch (e) {
            res = { ok: false, data: {} };
        }
        if (!res.ok || !res.data) {
            const { content } = modal();
            if (content) content.innerHTML = `<div class="biomed-card"><p class="biomed-bad" role="alert">${esc(t('biomed.card.not_found'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.biomed.card.close">${esc(t('biomed.card.close'))}</button></div>`;
            return;
        }
        await loadOptions(res.data);
        show(res.data);
    }

    async function openNew(defaults) {
        const d = defaults || {};
        const p = { id: null, name: String(d.name || ''), status: 'active', hardware_id: d.hardware_id || null, sector_id: d.sector_id || null,
            room_id: d.room_id || null, device: null, nics: [], maintenance: [] };
        loading();
        await loadOptions(p);
        if (p.hardware_id) {
            const device = card.devices.find(x => String(x.ID) === String(p.hardware_id));
            if (device) p.device = { ip: device.IP_Address, mac: device.MAC_Address, online: Omnia.status && Omnia.status.isOnline ? Omnia.status.isOnline(device) : false };
            // the card of a device starts where the device is
            const here = device && !p.sector_id ? card.sectors.find(s => String(s.Nome || '').trim().toLowerCase() === String(device.Reparto || '').trim().toLowerCase()) : null;
            if (here) {
                p.sector_id = here.ID;
                p.room_id = p.room_id || device.room_id || null;
                await loadRooms(p.sector_id);
            }
        }
        show(p);
    }

    function close() {
        card.product = null;
        if (typeof window.hideModalOverlay === 'function') window.hideModalOverlay();
    }

    // ---------- live hints and location ----------

    function value(name) {
        const el = document.getElementById('biomed-f-' + name);
        return el ? el.value : '';
    }

    function refreshHints() {
        const current = {};
        Object.keys(CHECKED).concat(['comm_vendor', 'comm_model']).forEach(k => { current[k] = value(k); });
        const missing = missingFields(current);
        Object.keys(CHECKED).forEach(k => {
            const el = document.getElementById('biomed-f-' + k);
            if (el && el.classList) el.classList.toggle('biomed-missing', missing.includes(k));
        });
        const hint = document.getElementById('biomed-hint');
        if (hint) hint.innerHTML = hintHtml(current);
    }

    async function sectorChanged(sectorId) {
        await loadRooms(sectorId);
        const room = document.getElementById('biomed-f-room_id');
        if (!room) return;
        room.innerHTML = [`<option value="">${esc(t('biomed.no_room'))}</option>`]
            .concat(card.rooms.map(r => `<option value="${esc(r.id)}">${esc(r.name)}</option>`)).join('');
    }

    // ---------- save / delete ----------

    function collect() {
        const body = {};
        FIELDS.forEach(k => { body[k] = value(k); });
        ['hardware_id', 'sector_id', 'room_id', 'connected_via_id'].forEach(k => { body[k] = body[k] ? Number(body[k]) : null; });
        return body;
    }

    async function save() {
        if (card.saving || !card.product) return;
        const error = document.getElementById('biomed-f-error');
        const body = collect();
        if (!String(body.name || '').trim()) {
            if (error) error.textContent = t('biomed.error.name_required');
            return;
        }
        card.saving = true;
        const id = card.product.id;
        try {
            const res = id
                ? await Omnia.api.put(`/api/biomed/assets/${encodeURIComponent(id)}`, body, { withStatus: true })
                : await Omnia.api.post('/api/biomed/assets', body, { withStatus: true });
            if (!res.ok) {
                if (error && res.status !== 403) error.textContent = errorText(res.data);
                return;
            }
            ui().toast(t('biomed.saved'), 'success');
            Omnia.biomed.list.changed();
            const saved = res.data && res.data.id ? res.data.id : id;
            if (saved) await open(saved);
        } catch (e) {
            if (error) error.textContent = t('biomed.error.generic');
        } finally {
            card.saving = false;
        }
    }

    async function remove() {
        const p = card.product;
        if (!p || !p.id) return;
        const ok = await window.showConfirmDialog({ message: t('biomed.delete_confirm', { name: String(p.name || '') }), variant: 'danger' });
        if (!ok) return;
        const res = await Omnia.api.delete(`/api/biomed/assets/${encodeURIComponent(p.id)}`, undefined, { withStatus: true }).catch(() => ({ ok: false, data: {} }));
        if (!res.ok) {
            if (res.status !== 403) ui().toast(errorText(res.data), 'error');
            return;
        }
        ui().toast(t('biomed.deleted'), 'success');
        close();
        Omnia.biomed.list.changed();
    }

    // reloads the open card after a network card or maintenance change
    async function reload() {
        if (card.product && card.product.id) await open(card.product.id);
    }

    Omnia.biomed.card = { open, openNew, close, save, remove, reload, refreshHints, sectorChanged, missingFields, errorText, current: () => card.product };
})(window);
