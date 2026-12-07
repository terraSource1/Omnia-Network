// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20y E: the "Technical card" tab of an inventory device, with mocked API answers
// (GET /api/asset-types, GET/PUT /api/asset-profiles/:id, POST .../autofill).
//  1. Every kind draws its fields in the fixed group order, each with the input of its type.
//  2. Source badges (SNMP / Scan / Manual) next to saved values only.
//  3. Lifecycle badges: warranty expired / within 90 days / valid, end of support reached / within 180 days.
//  4. Read only below Management: no input, no save, no fill, no write request.
//  5. Save: the kind and the typed values (numbers for int fields, empty fields left out); typed
//     values survive a kind change; a bad number or a 400 is shown (escaped) and nothing is lost.
//  6. Fill: the filled fields are lit, a toast says how many, an unsaved typed value is kept;
//     snmp "not_configured" explains how to add the device to SNMP and links the SNMP page.
//  7. A hostile SNMP string is escaped everywhere (inputs, textarea, select, read-only values, kind).
//  8. The device window: a "Technical card" tab next to "Details", for editors and read-only users.
//  9. Every text in five languages, every contract field, kind and group named.
// 10. The inventory list: a compact lifecycle marker per row from ONE GET /api/asset-profiles/lifecycle
//     per list load (no request per row), escaped, kept in step after a save; nothing when it fails.
//
//   node backend/tests/test_asset_profile_card_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);
const LANGS = ['it', 'de', 'en', 'fr', 'es'];
const LOCALES = {};
for (const lang of LANGS) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
const fill = (text, params) => text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
global.t = (key, params = {}) => {
    if (!(key in EN)) throw new Error('missing key ' + key);
    return fill(EN[key], params);
};
global.tOpt = (key, params = {}) => (key in EN ? fill(EN[key], params) : '');
const EVIL = '"><img src=x onerror=alert(1)>';
const MAC = 'aa-bb-cc-00-00-01';

// ---- a tiny DOM: an element with an id in an element's markup becomes a child when asked for ----
const unescape = s => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, '&');
class El {
    constructor(id, parent, tag, attrs, after) {
        this.id = id;
        this.parent = parent || null;
        this.tagName = (tag || 'div').toUpperCase();
        this._html = '';
        this.kids = new Map();
        this.style = {};
        this.hidden = /\shidden[\s>]|\shidden$/.test(attrs || '');
        this.isConnected = true;
        const classes = new Set();
        this.classList = { add: c => classes.add(c), remove: c => classes.delete(c), toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: c => classes.has(c) };
        this.attrs = {};
        this.value = El.valueOf(this.tagName, attrs || '', after || '');
    }
    static valueOf(tag, attrs, after) {
        if (tag === 'TEXTAREA') return unescape(after.slice(0, after.indexOf('</textarea>')));
        if (tag === 'SELECT') {
            const body = after.slice(0, after.indexOf('</select>'));
            const chosen = /<option value="([^"]*)" selected>/.exec(body) || /<option value="([^"]*)"/.exec(body);
            return chosen ? unescape(chosen[1]) : '';
        }
        const v = /\svalue="([^"]*)"/.exec(attrs);
        return v ? unescape(v[1]) : '';
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = String(v); this.kids.clear(); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    querySelector(selector) { const m = /^#([\w-]+)$/.exec(selector); return m ? find(this, m[1]) : null; }
    insertAdjacentHTML(where, html) { (this.parent || this)._html += html; }
    replaceChildren() { this.innerHTML = ''; }
}
function find(el, id) {
    if (el.kids.has(id)) return el.kids.get(id);
    const m = new RegExp(`<([a-z]+)([^>]*\\sid="${id}"[^>]*)>`).exec(el._html);
    if (m) {
        const kid = new El(id, el, m[1], m[2], el._html.slice(m.index + m[0].length));
        el.kids.set(id, kid);
        return kid;
    }
    for (const kid of el.kids.values()) {
        const found = find(kid, id);
        if (found) return found;
    }
    return null;
}
const root = new El('root');
global.document = {
    getElementById: id => find(root, id),
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: () => new El('made', root),
    body: { appendChild() {} },
};
const modalArea = () => find(root, 'modal-content-area');
const paneHtml = () => find(root, 'inv-dev-card').innerHTML;

// ---- the app around the modules -------------------------------------------------------------------
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
let role = 'management';
const toasts = [];
const views = [];
global.window = global;
global.canDo = level => LEVELS[role] >= LEVELS[level];
global.showToast = (msg, type) => toasts.push([msg, type]);
global.closeModal = () => { find(root, 'modal-overlay').style.display = 'none'; };
global.loadView = async (view, title) => { views.push([view, title]); };
global.serverText = (msg, fallback) => (typeof msg === 'string' ? msg : fallback);
global.currentLang = 'en';
global.addEventListener = () => {};
global.sessionStorage = { setItem() {}, getItem: () => null };
global.Omnia = { access: { canOpenView: view => view !== 'manutenzione' }, fleet: {}, api: {}, status: { isOnline: () => true } };
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons

// ---- the contract: kinds and their fields --------------------------------------------------------
const f = (key, type, group, extra) => Object.assign({ key, type, group, auto: false }, extra || {});
const COMMON = [
    f('manufacturer', 'text', 'identity', { auto: true }), f('model', 'text', 'identity', { auto: true }),
    f('serial', 'text', 'identity', { auto: true }), f('firmware', 'text', 'identity', { auto: true }),
    f('owner', 'text', 'identity', { max_length: 120 }), f('notes', 'textarea', 'identity', { max_length: 4000 }),
    f('mgmt_ip', 'ip', 'network', { auto: true }), f('hostname', 'text', 'network', { auto: true }),
    f('rack', 'text', 'location'), f('rack_unit', 'int', 'location'), f('location_note', 'textarea', 'location'),
    f('purchase_date', 'date', 'lifecycle'), f('warranty_end', 'date', 'lifecycle'), f('end_of_support', 'date', 'lifecycle'),
    f('contract', 'text', 'lifecycle'),
];
const SPECIFIC = {
    switch: [f('port_count', 'int', 'specific', { auto: true, min: 1, max: 1024 }), f('uplinks', 'text', 'specific'), f('vlans', 'textarea', 'specific'),
        f('stack_members', 'int', 'specific'), f('poe_budget_w', 'int', 'specific')],
    router: [f('wan_links', 'textarea', 'specific'), f('routing_protocols', 'text', 'specific')],
    firewall: [f('ha_role', 'select', 'specific', { options: ['standalone', 'active', 'passive'] }), f('license_end', 'date', 'specific')],
    access_point: [f('ssids', 'textarea', 'specific'), f('controller', 'text', 'specific')],
    printer: [f('page_count', 'int', 'specific', { auto: true })],
    server: [f('cpu', 'text', 'specific'), f('ram_gb', 'int', 'specific'), f('os', 'text', 'specific'), f('role', 'text', 'specific')],
    pc: [f('assigned_user', 'text', 'specific'), f('os', 'text', 'specific')],
    plc: [f('protocol', 'select', 'specific', { options: ['modbus_tcp', 'profinet', 'ethernet_ip', 's7', 'opc_ua', 'bacnet', 'other'] }), f('rack_slot', 'text', 'specific')],
    ups: [f('battery_date', 'date', 'specific'), f('load_percent', 'int', 'specific', { auto: true })],
    other: [],
};
const KINDS = Object.keys(SPECIFIC);
// the server sends groups mixed: the card orders them
const TYPES = KINDS.map(kind => ({ kind, fields: [...SPECIFIC[kind], ...COMMON.slice().reverse()] }));

// ---- mocked API -----------------------------------------------------------------------------------
const gets = [];
const writes = [];
let profile;
let saveAnswer;
let autofillAnswer;
const answer = (data, status = 200) => ({ ok: status < 400, status, data });
let lifecycleAnswer = () => answer([]);
let devicesList = [];
Omnia.api.get = async (url, opts) => {
    gets.push(url);
    if (url === '/api/asset-profiles/lifecycle') return lifecycleAnswer();
    if (url === '/api/it-assets/devices') return answer({ devices: devicesList });
    if (url === '/api/asset-types') return answer(TYPES);
    if (/^\/api\/asset-profiles\/\d+$/.test(url)) return answer(profile);
    return answer(null);
};
Omnia.api.put = async (url, body, opts) => {
    writes.push(['PUT', url, body]);
    return saveAnswer(body);
};
Omnia.api.post = async (url, body, opts) => {
    writes.push(['POST', url, body]);
    return url.endsWith('/autofill') ? autofillAnswer() : answer(null);
};
Omnia.api.delete = async () => answer(null);

const DEV = { ID: 1, MAC_Address: MAC, Nome: EVIL, Tipo_Dispositivo: 'Access Point', Reparto: 'Office', IP_Address: '192.0.2.10' };
global.__inventoryAssets = [DEV];

for (const file of ['fleet_areas_labels.js', 'fleet_inventory_modals.js', 'inventory_device_maintenance.js', 'asset_profile_fields.js', 'asset_profile_card.js']) {
    new Function('window', read('frontend/js/views/' + file))(global);
}
const card = Omnia.assetProfile.card;
const fields = Omnia.assetProfile.fields;

function blank(kind, extra) {
    return Object.assign({ asset_id: 1, kind, suggested_kind: null, values: {}, sources: {}, updated_at: null, updated_by: null }, extra || {});
}
function reset(p) {
    gets.length = 0; writes.length = 0; toasts.length = 0; views.length = 0;
    role = 'management';
    profile = p || blank('switch');
    saveAnswer = body => answer(Object.assign(blank(body.kind), { values: body.values, sources: Object.fromEntries(Object.keys(body.values).map(k => [k, 'manual'])) }));
    autofillAnswer = () => answer(Object.assign(blank(profile.kind), { values: {}, filled: [] }));
    root.innerHTML = '<div id="modal-content-area"></div><div id="modal-overlay"></div><div id="inv-dev-card"></div>';
}
const typeIn = (key, value) => { find(root, 'apc-f-' + key).value = value; };
const iso = days => { const d = new Date(); d.setDate(d.getDate() + days); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };

let failures = 0;
async function check(name, fn) {
    try {
        await fn();
        console.log(`ok   ${name}`);
    } catch (e) {
        failures++;
        console.log(`FAIL ${name}\n     ${e.stack || e.message}`);
    }
}

(async () => {
    // ---------------------------------------------------------------- 1. kinds and fields
    await check('every kind draws its fields in group order, each with the input of its type', async () => {
        for (const kind of KINDS) {
            reset(blank(kind));
            await card.load(DEV);
            const html = paneHtml();
            assert(html.includes(`<option value="${kind}" selected>${escapeHTML(EN['asset_profile.kind.' + kind])}</option>`), kind + ': the kind is chosen');
            for (const field of [...COMMON, ...SPECIFIC[kind]]) assert(html.includes(`id="apc-f-${field.key}"`), `${kind}: ${field.key}`);
            const legends = [...html.matchAll(/<legend>([^<]+)<\/legend>/g)].map(m => m[1]);
            const order = ['identity', 'network', 'location', 'lifecycle', 'specific'].filter(g => g !== 'specific' || SPECIFIC[kind].length)
                .map(g => escapeHTML(EN['asset_profile.group.' + g]));
            assert.deepStrictEqual(legends, order, kind + ': groups in order');
        }
        reset(blank('switch'));
        await card.load(DEV);
        const html = paneHtml();
        assert(/<input type="number" step="1"[^>]*id="apc-f-port_count"/.test(html), 'int: a number input');
        assert(/<input type="date"[^>]*id="apc-f-warranty_end"/.test(html), 'date: a date input');
        assert(/<textarea id="apc-f-vlans"/.test(html), 'textarea');
        assert(/<input type="text"[^>]*id="apc-f-mgmt_ip"[^>]*data-kind="ip"/.test(html), 'ip: a text input marked ip');
        assert(html.includes(escapeHTML(EN['asset_profile.auto_hint'])), 'auto fields are marked');
        assert(!/type="password"/.test(html), 'never a password field');
        assert(/<input type="number"[^>]*id="apc-f-port_count"[^>]* min="1" max="1024"/.test(html), 'int: min and max from the server');
        assert(/<input type="text"[^>]*id="apc-f-owner"[^>]* maxlength="120"/.test(html), 'text: max_length');
        assert(/<textarea id="apc-f-notes"[^>]* maxlength="4000"/.test(html), 'textarea: max_length');
        assert(!/id="apc-f-rack_unit"[^>]*(min|max)=/.test(html), 'no limit sent: none set');
        reset(blank('firewall', { values: { ha_role: 'passive' } }));
        await card.load(DEV);
        assert(/<select id="apc-f-ha_role"[^>]*>.*<option value="active">Active<\/option>/.test(paneHtml()), 'select: its options, translated');
        assert(paneHtml().includes(`<option value="passive" selected>${escapeHTML(EN['asset_profile.option.passive'])}</option>`));
        assert.strictEqual(gets.filter(u => u === '/api/asset-types').length, 0, 'the kinds are read once per page load');
        role = 'read';
        await card.load(DEV);
        assert(paneHtml().includes(`<span class="apc-value">${escapeHTML(EN['asset_profile.option.passive'])}</span>`), 'read only: the translated option');
        // a value the build has no text for: the raw value, escaped
        assert.strictEqual(fields.optionLabel('rs485'), 'rs485');
        assert(fields.inputHtml({ key: 'x', type: 'select', options: ['<b>'] }, '').includes('<option value="&lt;b&gt;">&lt;b&gt;</option>'));
        for (const lang of LANGS) {
            for (const o of ['standalone', 'active', 'passive', 'modbus_tcp', 'profinet', 'ethernet_ip', 's7', 'opc_ua', 'bacnet', 'other']) {
                assert(LOCALES[lang]['asset_profile.option.' + o], `${lang} option ${o}`);
            }
        }
    });

    await check('no kind yet: the suggested kind is chosen and marked; nothing suggested asks to choose', async () => {
        reset(blank(null, { suggested_kind: 'printer' }));
        await card.load(DEV);
        let html = paneHtml();
        assert(html.includes('<option value="printer" selected>') && html.includes('id="apc-suggested"'));
        assert(html.includes('id="apc-f-page_count"'));
        reset(blank(null));
        await card.load(DEV);
        html = paneHtml();
        assert(html.includes(`<option value="" selected>${escapeHTML(EN['asset_profile.kind_choose'])}</option>`) && html.includes('id="apc-no-fields"'));
        await card.save();
        assert.strictEqual(writes.length, 0, 'no save without a kind');
        assert(paneHtml().includes(escapeHTML(EN['asset_profile.error.kind'])));
    });

    // ---------------------------------------------------------------- 2. sources
    await check('a source badge next to each saved value, none for an empty field', async () => {
        reset(blank('switch', { values: { manufacturer: 'Cisco', mgmt_ip: '192.0.2.1', owner: 'IT', serial: '' },
            sources: { manufacturer: 'snmp', mgmt_ip: 'scan', owner: 'manual', serial: 'snmp', model: 'snmp' } }));
        await card.load(DEV);
        const html = paneHtml();
        const row = key => html.slice(html.indexOf(`id="apc-row-${key}"`), html.indexOf('</div></div>', html.indexOf(`id="apc-row-${key}"`)));
        assert(row('manufacturer').includes(`<span class="apc-src apc-src-snmp">${EN['asset_profile.source.snmp']}</span>`));
        assert(row('mgmt_ip').includes(`<span class="apc-src apc-src-scan">${EN['asset_profile.source.scan']}</span>`));
        assert(row('owner').includes(`<span class="apc-src apc-src-manual">${EN['asset_profile.source.manual']}</span>`));
        assert(!row('serial').includes('apc-src') && !row('model').includes('apc-src'), 'no badge without a value');
        assert.strictEqual(fields.sourceBadge('<b>'), '', 'an unknown source draws nothing');
    });

    // ---------------------------------------------------------------- 3. lifecycle
    await check('lifecycle badges for warranty and end of support', async () => {
        const now = new Date(2026, 10, 18);
        const codes = values => fields.lifecycle(values, now).map(i => i.code);
        assert.deepStrictEqual(codes({ warranty_end: '2026-11-17' }), ['warranty_expired']);
        assert.deepStrictEqual(codes({ warranty_end: '2026-11-18' }), ['warranty_expiring']);
        assert.deepStrictEqual(codes({ warranty_end: '2027-02-16' }), ['warranty_expiring'], '90 days');
        assert.deepStrictEqual(codes({ warranty_end: '2027-02-17' }), ['warranty_valid'], '91 days');
        assert.deepStrictEqual(codes({ end_of_support: '2026-11-18' }), ['support_reached']);
        assert.deepStrictEqual(codes({ end_of_support: '2027-05-17' }), ['support_near'], '180 days');
        assert.deepStrictEqual(codes({ end_of_support: '2027-05-18' }), [], 'later: no badge');
        assert.deepStrictEqual(codes({ warranty_end: 'soon', end_of_support: EVIL }), [], 'not a date: no badge');
        reset(blank('server', { values: { warranty_end: iso(-1), end_of_support: iso(30) } }));
        await card.load(DEV);
        const head = paneHtml().slice(paneHtml().indexOf('id="apc-lifecycle"'));
        assert(head.includes('apc-life-bad" data-life="warranty_expired"') && head.includes('apc-life-warn" data-life="support_near"'));
    });

    // ---------------------------------------------------------------- 4. read only
    await check('below Management the card is read only and writes nothing', async () => {
        reset(blank('switch', { values: { manufacturer: EVIL, port_count: 48 }, sources: { manufacturer: 'snmp' } }));
        role = 'operational';
        await card.load(DEV);
        const html = paneHtml();
        assert(!html.includes('<input') && !html.includes('<select') && !html.includes('<textarea') && !html.includes('apc-form'));
        assert(!html.includes('id="apc-autofill"') && !html.includes('id="apc-save"'));
        assert(html.includes('id="apc-read-only"') && html.includes(`<strong id="apc-kind-value">${EN['asset_profile.kind.switch']}</strong>`));
        assert(html.includes(`<dd id="apc-v-port_count"><span class="apc-value">48</span>`));
        assert(html.includes(escapeHTML(EVIL)) && !html.includes('<img'), 'values escaped');
        await card.save();
        await card.autofill();
        card.changeKind('router');
        assert.strictEqual(writes.length, 0, 'no write request');
        assert(paneHtml().includes('id="apc-v-port_count"'), 'the kind is unchanged');
    });

    // ---------------------------------------------------------------- 5. save
    await check('save sends the kind and the typed values; typed values survive a kind change', async () => {
        reset(blank('switch', { values: { manufacturer: 'Cisco', model: 'C9200', notes: 'old' }, sources: { manufacturer: 'snmp' } }));
        await card.load(DEV);
        typeIn('model', '  C9300-48P ');
        typeIn('port_count', '48');
        typeIn('notes', '');
        typeIn('warranty_end', '2027-01-31');
        card.changeKind('router');
        assert(paneHtml().includes('id="apc-f-wan_links"') && !paneHtml().includes('id="apc-f-port_count"'));
        assert.strictEqual(find(root, 'apc-f-model').value, '  C9300-48P ', 'the typed model is still there');
        card.changeKind('switch');
        assert.strictEqual(find(root, 'apc-f-port_count').value, '48', 'back on switch: the port count is kept');
        typeIn('rack_unit', '12');
        await card.save();
        assert.deepStrictEqual(writes, [['PUT', '/api/asset-profiles/1', {
            kind: 'switch', values: { manufacturer: 'Cisco', model: 'C9300-48P', port_count: 48, warranty_end: '2027-01-31', rack_unit: 12 },
        }]]);
        assert.deepStrictEqual(toasts.at(-1), [EN['asset_profile.saved'], 'success']);
        assert(paneHtml().includes(`<span class="apc-src apc-src-manual">`), 'the answer is drawn');
    });

    await check('a bad number or a refused save is shown, escaped, and nothing typed is lost', async () => {
        reset(blank('server'));
        await card.load(DEV);
        typeIn('ram_gb', 'lots');
        typeIn('cpu', 'Xeon');
        await card.save();
        assert.strictEqual(writes.length, 0, 'nothing sent with a bad number');
        assert(paneHtml().includes(escapeHTML(t('asset_profile.error.int', { fields: EN['asset_profile.field.ram_gb'] }))));
        assert.strictEqual(find(root, 'apc-f-cpu').value, 'Xeon');
        typeIn('ram_gb', '64');
        saveAnswer = () => answer({ detail: EVIL }, 400);
        await card.save();
        assert.strictEqual(writes.length, 1);
        const html = paneHtml();
        assert(html.includes(`<p class="mnt-bad" role="alert" id="apc-error">${escapeHTML(EVIL)}</p>`) && !html.includes('<img'));
        assert.strictEqual(find(root, 'apc-f-ram_gb').value, '64', 'the typed values stay');
        saveAnswer = () => answer({}, 500);
        await card.save();
        assert(paneHtml().includes(escapeHTML(EN['asset_profile.error.save'])));
        // a coded 400: translated, naming the field by its label
        saveAnswer = () => answer({ detail: 'ram_gb: out of range', code: 'invalid_value', field: 'ram_gb', reason: 'out_of_range' }, 400);
        await card.save();
        const coded = escapeHTML(t('asset_profile.error.invalid_value', { field: EN['asset_profile.field.ram_gb'] }) + ' ' + EN['asset_profile.reason.out_of_range']);
        assert(paneHtml().includes(`id="apc-error">${coded}</p>`), paneHtml().slice(0, 600));
        saveAnswer = () => answer({ detail: 'x', code: 'unknown_field', field: '<b>evil</b>' }, 400);
        await card.save();
        assert(paneHtml().includes(escapeHTML(t('asset_profile.error.unknown_field', { field: '<b>evil</b>' }))) && !paneHtml().includes('<b>evil'), 'an unknown field key, escaped');
        saveAnswer = () => answer({ detail: 'kind?', code: 'unknown_kind' }, 400);
        await card.save();
        assert(paneHtml().includes(escapeHTML(EN['asset_profile.error.unknown_kind'])));
        saveAnswer = () => answer({ detail: 'plain server text', code: 'something_new' }, 400);
        await card.save();
        assert(paneHtml().includes('id="apc-error">plain server text</p>'), 'an unknown code: the detail');
        for (const code of ['invalid_body', 'unknown_kind', 'unknown_field', 'invalid_value']) assert(EN['asset_profile.error.' + code]);
        for (const reason of ['not_text', 'too_long', 'not_an_int', 'out_of_range', 'not_a_date', 'not_an_ip', 'not_an_option']) {
            for (const lang of LANGS) assert(LOCALES[lang]['asset_profile.reason.' + reason], `${lang} ${reason}`);
        }
    });

    // ---------------------------------------------------------------- 6. fill
    await check('fill lights the filled fields, counts them and keeps an unsaved typed value', async () => {
        reset(blank('switch', { values: { owner: 'IT' }, sources: { owner: 'manual' } }));
        await card.load(DEV);
        typeIn('serial', 'TYPED-1');
        autofillAnswer = () => answer(Object.assign(blank('switch'), {
            values: { owner: 'IT', manufacturer: 'Cisco', model: 'C9200', serial: 'FROM-SNMP', port_count: 24 },
            sources: { owner: 'manual', manufacturer: 'snmp', model: 'snmp', serial: 'snmp', port_count: 'snmp' },
            filled: ['manufacturer', 'model', 'serial', 'port_count'],
        }));
        await card.autofill();
        assert.deepStrictEqual(writes.map(w => w.slice(0, 2)), [['POST', '/api/asset-profiles/1/autofill']]);
        const html = paneHtml();
        for (const key of ['manufacturer', 'model', 'port_count']) assert(html.includes(`class="apc-field apc-filled" id="apc-row-${key}"`), key);
        assert(html.includes('class="apc-field" id="apc-row-serial"'), 'a typed value is not lit');
        assert.strictEqual(find(root, 'apc-f-serial').value, 'TYPED-1', 'nor overwritten');
        assert.strictEqual(find(root, 'apc-f-manufacturer').value, 'Cisco');
        assert.deepStrictEqual(toasts.at(-1), [t('asset_profile.autofill_done', { count: 3 }), 'success']);
        assert(!html.includes('id="apc-snmp-hint"'));
        await card.save();
        assert(!paneHtml().includes('apc-filled'), 'saved: the light goes off');
        assert.strictEqual(writes.at(-1)[2].values.serial, 'TYPED-1');
    });

    await check('SNMP not configured: the card explains it and links the SNMP page', async () => {
        reset(blank('printer'));
        await card.load(DEV);
        autofillAnswer = () => answer(Object.assign(blank('printer'), { values: {}, filled: [], snmp: 'not_configured' }));
        await card.autofill();
        const html = paneHtml();
        assert(html.includes('id="apc-snmp-hint"') && html.includes(escapeHTML(EN['asset_profile.snmp_missing'])));
        assert(html.includes('data-on-click="Omnia.assetProfile.card.openSnmp"'));
        assert.deepStrictEqual(toasts.at(-1), [EN['asset_profile.autofill_none'], 'info']);
        await card.openSnmp();
        assert.deepStrictEqual(views.at(-1), ['snmp', EN['snmp.title']]);
        assert.strictEqual(find(root, 'modal-overlay').style.display, 'none', 'the device window closes');
        reset(blank('printer'));
        await card.load(DEV);
        autofillAnswer = () => answer({ detail: 'x' }, 500);
        await card.autofill();
        assert(paneHtml().includes(escapeHTML(EN['asset_profile.error.autofill'])));
    });

    await check('SNMP read failed: a short translated reason, the stored values were used', async () => {
        const codes = ['disabled', 'device_disabled', 'credentials_error', 'bad_address', 'timeout', 'auth_error', 'decode_error', 'agent_error', 'network_error'];
        for (const code of codes) {
            reset(blank('switch'));
            await card.load(DEV);
            autofillAnswer = () => answer(Object.assign(blank('switch'), { values: { model: 'C9200' }, filled: ['model'], snmp: 'failed', snmp_error: code }));
            await card.autofill();
            const html = paneHtml();
            const text = t('asset_profile.snmp_failed', { reason: EN['asset_profile.snmp_error.' + code] });
            assert(html.includes('id="apc-snmp-hint"') && html.includes(escapeHTML(text)), code);
            assert(html.includes('class="apc-field apc-filled" id="apc-row-model"'), 'the scan values still light up');
            for (const lang of LANGS) assert(LOCALES[lang]['asset_profile.snmp_error.' + code], `${lang} ${code}`);
        }
        reset(blank('switch'));
        await card.load(DEV);
        autofillAnswer = () => answer(Object.assign(blank('switch'), { values: {}, filled: [], snmp: 'failed', snmp_error: EVIL }));
        await card.autofill();
        assert(paneHtml().includes(escapeHTML(t('asset_profile.snmp_failed', { reason: EN['asset_profile.snmp_error.unknown'] }))) && !paneHtml().includes('<img'));
        autofillAnswer = () => answer(Object.assign(blank('switch'), { values: {}, filled: [], snmp: 'ok' }));
        await card.autofill();
        assert(!paneHtml().includes('id="apc-snmp-hint"'), 'snmp ok: no notice');
    });

    // ---------------------------------------------------------------- 7. escaping
    await check('a hostile SNMP string is escaped in every place it can reach', async () => {
        const values = { manufacturer: EVIL, notes: EVIL + '</textarea><script>x</script>', ha_role: EVIL, warranty_end: EVIL };
        reset(blank('firewall', { values, sources: { manufacturer: EVIL, notes: 'snmp' }, updated_at: '2026-11-18T10:00:00Z', updated_by: EVIL }));
        await card.load(DEV);
        let html = paneHtml();
        assert(!html.includes('<img') && !html.includes('<script') && !/<\/textarea><script/.test(html), html);
        assert.strictEqual(find(root, 'apc-f-manufacturer').value, EVIL, 'the input holds the string as text');
        assert.strictEqual(find(root, 'apc-f-ha_role').value, EVIL, 'an unknown option is kept, escaped');
        assert(html.includes(escapeHTML(EVIL)));
        role = 'read';
        await card.load(DEV);
        html = paneHtml();
        assert(!html.includes('<img') && !html.includes('<script') && html.includes(escapeHTML(EVIL)));
        // a kind the server invents
        const hostile = '<svg onload=alert(1)>';
        TYPES.push({ kind: hostile, fields: [{ key: '<b>k</b>', type: 'text', group: '<i>g</i>' }] });
        role = 'management';
        fields.resetCache();
        profile = blank(hostile, { values: { '<b>k</b>': EVIL } });
        await card.load(DEV);
        html = paneHtml();
        assert(!html.includes('<svg') && !html.includes('<b>k') && !html.includes('<i>g') && !html.includes('<img'), html);
        TYPES.pop();
        fields.resetCache();
    });

    // ---------------------------------------------------------------- 8. the device window
    await check('the device window has a "Technical card" tab for editors and read-only users', async () => {
        reset(blank('access_point', { values: { ssids: 'Office' } }));
        await Omnia.inventory.deviceTabs.open(MAC, 'card');
        let html = modalArea().innerHTML;
        assert(html.includes('id="edit-hw-form"') && html.includes('id="inv-dev-tab-card"') && html.includes(escapeHTML(EN['inventory.device.tab.card'])));
        assert(!html.includes('id="inv-dev-tab-maintenance"'), 'no maintenance tab without its area');
        assert.strictEqual(find(root, 'edit-hw-form').hidden, true, 'the form is hidden on the card tab');
        assert.strictEqual(find(root, 'inv-dev-card').hidden, false);
        assert(gets.includes('/api/asset-profiles/1'));
        assert(find(root, 'inv-dev-card').innerHTML.includes('id="apc-f-ssids"'));
        Omnia.inventory.deviceTabs.show('details');
        assert(find(root, 'edit-hw-form').hidden === false && find(root, 'inv-dev-card').hidden === true);
        // read only
        reset(blank('access_point', { values: { ssids: 'Office' } }));
        role = 'operational';
        await Omnia.inventory.deviceTabs.open(MAC);
        html = modalArea().innerHTML;
        assert(html.includes('id="inv-dev-window"') && html.includes('id="inv-dev-tab-card"') && !html.includes('id="edit-hw-form"'));
        assert(!html.includes('<img'), 'the device name is escaped');
        assert(!gets.some(u => u.startsWith('/api/asset-profiles/')), 'the card loads when its tab opens');
        await Omnia.inventory.deviceTabs.show('card');
        assert(find(root, 'inv-dev-facts').hidden === true && find(root, 'inv-dev-card').innerHTML.includes('id="apc-read-only"'));
        // an inventory row without its ID
        reset();
        await card.load({ MAC_Address: MAC });
        assert(paneHtml().includes('id="apc-no-id"') && gets.length === 0);
        // a failed read
        reset();
        profile = null;
        await card.load(DEV);
        assert(paneHtml().includes('id="apc-load-error"'));
    });

    // ---------------------------------------------------------------- 10. the list marker
    await check('the inventory rows show a lifecycle marker from ONE request per list load', async () => {
        reset();
        new Function('window', read('frontend/js/views/fleet_inventory.js'))(global);
        const realInterval = global.setInterval;
        global.setInterval = () => 0; // no auto refresh timer in the test
        const dev = (id, mac) => ({ ID: id, MAC_Address: mac, Nome: 'dev' + id, Tipo_Dispositivo: 'Switch', Reparto: 'IT', IP_Address: '192.0.2.' + id });
        devicesList = [DEV, dev(2, 'aa-bb-cc-00-00-02'), dev(3, 'aa-bb-cc-00-00-03'), dev(4, 'aa-bb-cc-00-00-04')];
        lifecycleAnswer = () => answer([
            { asset_id: 1, warranty_end: iso(-3), end_of_support: iso(100) },
            { asset_id: 2, warranty_end: iso(400), end_of_support: null },
            { asset_id: 3, warranty_end: EVIL, end_of_support: '<b>2026-01-01</b>' },
        ]);
        const rows = () => {
            const html = find(root, 'inv-list').innerHTML;
            return Object.fromEntries(html.split('<tr id="inv-row-').slice(1).map(r => [r.slice(0, r.indexOf('"')), r]));
        };
        try {
            root.innerHTML += '<div id="inv-list"></div>';
            await Omnia.fleet.renderInventoryDevices(find(root, 'inv-list'));
            assert.strictEqual(gets.filter(u => u === '/api/asset-profiles/lifecycle').length, 1, 'one lifecycle request');
            assert(!gets.some(u => /^\/api\/asset-profiles\/\d/.test(u)), 'no request per row');
            let r = rows();
            assert.strictEqual(Object.keys(r).length, 4);
            assert(r.aabbcc000001.includes('data-life="warranty_expired"') && r.aabbcc000001.includes('data-life="support_near"'));
            assert(r.aabbcc000001.includes(`>${EN['asset_profile.marker.warranty_expired']}</span>`), 'a short text');
            assert(r.aabbcc000001.includes(escapeHTML(t('asset_profile.lifecycle.support_near', { date: fields.dateText(iso(100)) }))), 'the full text as its title');
            assert(!r.aabbcc000002.includes('apc-mark'), 'a valid warranty draws no marker');
            assert(!r.aabbcc000003.includes('apc-mark') && !r.aabbcc000003.includes('<img') && !r.aabbcc000003.includes('<b>'), 'not dates: no marker');
            assert(!r.aabbcc000004.includes('apc-mark'), 'no card: no marker');
            // a saved card updates the marker without a new request
            reset(blank('switch'));
            await card.load(dev(2, 'aa-bb-cc-00-00-02'));
            typeIn('warranty_end', iso(-1));
            gets.length = 0;
            await card.save();
            assert(fields.rowMarker(2).includes('data-life="warranty_expired"'));
            assert(!gets.includes('/api/asset-profiles/lifecycle'));
            // the request fails: no marker and no error
            for (const failing of [() => answer({ detail: 'Not Found' }, 404), () => { throw new Error('network'); }]) {
                reset();
                root.innerHTML += '<div id="inv-list"></div>';
                lifecycleAnswer = failing;
                await Omnia.fleet.renderInventoryDevices(find(root, 'inv-list'));
                const html = find(root, 'inv-list').innerHTML;
                assert(html.includes('id="inventory-tbody"') && !html.includes('apc-mark'), 'the table without markers');
                assert(!toasts.length, 'no error shown');
            }
        } finally {
            global.setInterval = realInterval;
            lifecycleAnswer = () => answer([]);
        }
    });

    // ---------------------------------------------------------------- 9. texts
    await check('every text in five languages, every contract field, kind and group named', async () => {
        const code = read('frontend/js/views/asset_profile_card.js') + read('frontend/js/views/asset_profile_fields.js')
            + read('frontend/js/views/inventory_device_maintenance.js');
        const literal = [...new Set(code.match(/'(?:asset_profile|inventory\.device)\.[a-z_.]+[a-z_]'/g).map(k => k.slice(1, -1)))]
            .filter(k => !/\.(field|kind|group)$/.test(k));
        const contract = [
            ...new Set([...COMMON, ...Object.values(SPECIFIC).flat()].map(x => 'asset_profile.field.' + x.key)),
            ...KINDS.map(k => 'asset_profile.kind.' + k),
            ...['identity', 'network', 'location', 'lifecycle', 'specific'].map(g => 'asset_profile.group.' + g),
        ];
        assert(literal.length >= 30, literal.join());
        assert.strictEqual(contract.length, 36 + 10 + 5);
        for (const lang of LANGS) {
            for (const key of [...literal, ...contract]) assert(typeof LOCALES[lang][key] === 'string' && LOCALES[lang][key], `${lang} ${key}`);
            for (const key of ['asset_profile.autofill_done', 'asset_profile.error.int']) {
                assert(/\{(count|fields)\}/.test(LOCALES[lang][key]), `${lang} ${key} keeps its placeholder`);
            }
        }
        const app = read('frontend/app.js');
        assert(app.indexOf("'js/views/asset_profile_fields.js'") < app.indexOf("'js/views/asset_profile_card.js'"), 'fields load before the card');
        assert(read('frontend/index.html').includes('href="css/asset_profile.css"'));
    });

    if (failures) {
        console.log(`\n${failures} check(s) failed`);
        process.exit(1);
    }
    console.log('\nAll technical card checks passed');
})();
