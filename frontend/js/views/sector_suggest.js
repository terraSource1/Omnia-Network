// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Suggestion after a scan (session 19e, part B): for a device the fixed rules recognised, the scan
// results, the unregistered devices list and the triage proposal show the device type of the
// sector catalogue and a department whose area fits, next to the "New hardware" buttons.
//   GET /api/iot/devices                                 -> category, kind (catalogue key), sector
//   GET /api/fleet/vertical-presets/<sector>/template    -> equipment [{key, name, areas}] (part A)
//   GET /api/fleet/sectors                               -> the departments that exist, with their area
// The kind's own catalogue comes first; a label printer of a factory finds its department in the
// manufacturing catalogue, which lists the same key.
// A suggestion is never applied by itself: the chip opens the "New hardware" window
// (Omnia.hardwareTriage, session 19h) for the device, and a person confirms it there. Without the
// catalogue (route missing) only the classifier's label is shown, and without a fitting department
// none is proposed (a department is never invented).
// Every device value (MAC, vendor, names) is attacker data: escaped, and never put in data-args
// except the MAC the scan read.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // sector id -> its template route (literal paths: the path checker reads literals)
    const TEMPLATE_PATHS = {
        hospital: '/api/fleet/vertical-presets/hospital/template',
        logistics: '/api/fleet/vertical-presets/logistics/template',
        manufacturing: '/api/fleet/vertical-presets/manufacturing/template',
        corporate: '/api/fleet/vertical-presets/corporate/template'
    };
    // what was loaded is reused for this long: a scan view renders several times in a row
    const MAX_AGE_MS = 30000;
    const state = { byMac: {}, templates: {}, sectors: [], loadedAt: 0, loading: null };

    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);
    const list = value => (Array.isArray(value) ? value : []);

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function macKey(raw) {
        return String(raw || '').trim().toUpperCase().replace(/-/g, ':');
    }

    // The area a department must have to fit `areaKey` of `sector`: hospital areas are stored
    // bare, the other sectors with their prefix (`logistics:inbound`).
    function storedArea(sector, areaKey) {
        return sector === 'hospital' ? String(areaKey) : `${sector}:${areaKey}`;
    }

    // The classifier's own words for a device: its category, and its kind when this build knows it.
    function classifierLabel(device) {
        const ui = Omnia.iot && Omnia.iot.ui;
        if (!ui) return '';
        const category = ui.categoryText(device.category);
        const kind = typeof ui.kindText === 'function' ? ui.kindText(device) : '';
        return kind ? `${category} · ${kind}` : category;
    }

    // The catalogue entry of `kind` in `sector`, and the first existing department whose area the
    // entry lists (null when none exists: a department is never invented).
    function entryIn(sector, kind, templates, sectors) {
        const template = has(templates, sector) ? templates[sector] : null;
        const entry = template && kind ? list(template.equipment).find(e => e && e.key === kind) : null;
        if (!entry) return null;
        const wanted = list(entry.areas).map(a => storedArea(sector, a));
        const department = list(sectors).find(s => s && typeof s.area === 'string' && wanted.includes(s.area)) || null;
        return { entry, department };
    }

    // What to propose for one classified device: the catalogue type (when a catalogue has the
    // key), the first existing department whose area the catalogue lists for it, and whether the
    // OT inventory is proposed. `type` falls back to the classifier's label.
    function suggestionFor(device, templates, sectors) {
        if (!device || !device.category || device.category === 'unknown') return null;
        const order = [device.sector, ...Object.keys(TEMPLATE_PATHS).filter(s => s !== device.sector)];
        const found = order.map(sector => entryIn(sector, device.kind, templates, sectors)).filter(Boolean);
        const best = found.find(f => f.department) || found[0] || null;
        const entry = best ? best.entry : null;
        const department = best ? best.department : null;
        return {
            mac: macKey(device.mac),
            type: entry && typeof entry.name === 'string' && entry.name ? entry.name : classifierLabel(device),
            fromCatalogue: !!entry,
            department: department ? { id: Number(department.ID), name: String(department.Nome || '') } : null,
            confidence: Math.max(0, Math.min(100, Math.round(Number(device.confidence) || 0))),
            otProposed: device.ot_inventory === 'proposed'
        };
    }

    function departmentLabel(department) {
        return typeof window.locSectorName === 'function' ? window.locSectorName(department.name) : department.name;
    }

    // `asText`: the same words without the button (the triage proposal in the action log)
    function chipHtml(s, asText) {
        const text = s.department
            ? t('sector_suggest.chip_department', { type: s.type, department: departmentLabel(s.department) })
            : t('sector_suggest.chip_type', { type: s.type });
        const ot = s.otProposed ? ` <span class="sector-suggest-ot" title="${esc(t('sector_suggest.ot_help'))}">${esc(t('sector_suggest.ot_proposed'))}</span>` : '';
        if (asText) return `<span class="sector-suggest-text" title="${esc(t('sector_suggest.help', { n: s.confidence }))}">💡 ${esc(text)}</span>${ot}`;
        return `<button type="button" class="panel-btn sector-suggest-chip" data-on-click="Omnia.sectorSuggest.open" data-args="${esc(JSON.stringify([s.mac]))}" title="${esc(t('sector_suggest.help', { n: s.confidence }))}">${esc(text)}</button>${ot}`;
    }

    async function load() {
        if (state.loadedAt && Date.now() - state.loadedAt < MAX_AGE_MS) return;
        if (!state.loading) {
            state.loading = (async () => {
                const data = await Omnia.api.get('/api/iot/devices', { orNull: true }).catch(() => null);
                const byMac = {};
                list(data && data.devices).forEach(d => {
                    if (d && typeof d.mac === 'string' && d.category && d.category !== 'unknown') byMac[macKey(d.mac)] = d;
                });
                const lang = encodeURIComponent(String(window.currentLang || 'en').slice(0, 2).toLowerCase());
                // a kind may sit in more than one catalogue: every catalogue is read once there is one
                const wanted = Object.values(byMac).some(d => d.kind) ? Object.keys(TEMPLATE_PATHS) : [];
                const templates = {};
                for (const sector of wanted) {
                    // part A serves these; a missing route answers 404 and the label is used instead
                    templates[sector] = await Omnia.api.get(`${TEMPLATE_PATHS[sector]}?lang=${lang}`, { orNull: true }).catch(() => null);
                }
                const sectors = wanted.length ? await Omnia.api.get('/api/fleet/sectors', { orNull: true }).catch(() => null) : null;
                Object.assign(state, { byMac, templates, sectors: list(sectors && sectors.sectors), loadedAt: Date.now() });
            })().finally(() => { state.loading = null; });
        }
        await state.loading;
    }

    function suggestionOf(mac) {
        const device = state.byMac[macKey(mac)];
        return device ? suggestionFor(device, state.templates, state.sectors) : null;
    }

    // The name of the department the classifier proposes for the scanned device with this MAC ('' when none).
    function departmentFor(mac) {
        const s = suggestionOf(mac);
        return s && s.department ? s.department.name : '';
    }

    // Fills every `.sector-suggest-slot` under `root` (the views render one per device, with the
    // scan's MAC in `data-suggest-mac`). Slots of devices without a suggestion stay empty.
    async function fill(root) {
        if (!root || typeof root.querySelectorAll !== 'function') return;
        const slots = Array.from(root.querySelectorAll('.sector-suggest-slot'));
        if (!slots.length) return;
        await load();
        slots.forEach(slot => {
            const s = suggestionOf(slot.getAttribute('data-suggest-mac'));
            slot.innerHTML = s ? chipHtml(s, slot.getAttribute('data-suggest-mode') === 'text') : '';
        });
    }

    // The chip: opens the "New hardware" window for the device, which shows the server's proposal
    // (category, area, type). Nothing is saved until the person confirms there.
    function open(mac) {
        const device = state.byMac[macKey(mac)];
        const triage = Omnia.hardwareTriage;
        if (!device || !suggestionOf(mac) || !triage || typeof triage.open !== 'function') return;
        triage.open({ ip: String(device.ip || ''), mac: String(device.mac || ''), hostname: String(device.hostname || ''), vendor: String(device.vendor || '') });
    }

    // `mode` 'text': the suggestion without its button
    function slotHtml(mac, mode) {
        return `<span class="sector-suggest-slot" data-suggest-mac="${esc(macKey(mac))}"${mode === 'text' ? ' data-suggest-mode="text"' : ''}></span>`;
    }

    Omnia.sectorSuggest = { fill, open, departmentFor, slotHtml, suggestionFor, chipHtml, load, state };
})(window);
