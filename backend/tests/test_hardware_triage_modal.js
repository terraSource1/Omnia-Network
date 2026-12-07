// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia "New hardware" window (frontend/js/views/hardware_triage_*.js, session 19h part C): the
// window renders the seven areas with the proposed one selected, escapes a hostile host name,
// vendor, category and evidence, keeps every pane inside its container, sends the confirm body in
// the fixed API shape for each area (IoT saves the category first, Biomedical opens the card, SNMP
// opens the SNMP form prefilled) and has a text for every refusal code.
//
//   node backend/tests/test_hardware_triage_modal.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const host = {};
new Function('window', read('frontend/js/locales/en.js'))(host);
const EN = host.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = (key, params) => (key in EN ? global.t(key, params) : '');

const EVIL = '<img src=x onerror=alert(1)>';
const MAC = 'AA:BB:CC:DD:EE:0F';
const PATH_MAC = encodeURIComponent(MAC);

// ---- a tiny DOM: elements by id, the shared modal ------------------------------------------------
const elements = {};
const element = id => (elements[id] = elements[id] || { id, innerHTML: '', value: '', style: {}, focus() {} });
element('modal-content-area');
element('modal-overlay');
global.document = { getElementById: id => elements[id] || null };

// ---- the API: answers per (method, path), every call recorded ---------------------------------------
const calls = [];
let answers = {};
const answer = (method, url) => {
    const key = method + ' ' + url.split('?')[0];
    const value = answers[key];
    if (value === undefined) throw new Error('unexpected request ' + key);
    return typeof value === 'function' ? value(url) : value;
};
const request = method => async (url, bodyOrOpts, opts) => {
    const body = method === 'GET' ? undefined : bodyOrOpts;
    const options = (method === 'GET' ? bodyOrOpts : opts) || {};
    calls.push({ method, url, body });
    const res = answer(method, url);
    if (options.withStatus) return res;
    return res.ok ? res.data : (options.orNull ? null : Promise.reject(new Error('http')));
};
const ok = data => ({ ok: true, status: 200, data });
const refused = (status, code) => ({ ok: false, status, data: { detail: code, code, error: code } });

const windowMock = { currentLang: 'en', locSectorName: name => name };
global.window = windowMock;
global.Omnia = { api: { get: request('GET'), post: request('POST'), put: request('PUT') } };
windowMock.Omnia = global.Omnia;
for (const file of ['iot_labels', 'hardware_triage_api', 'hardware_triage_modal']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(windowMock);
}
const HT = Omnia.hardwareTriage;
const A = HT.api;

const TYPES = [
    { key: 'pc', area: 'it', label_key: 'hardware_triage.area.it' },
    { key: 'camera', area: 'iot', label_key: 'iot.category.camera' },
    { key: 'plc', area: 'ot', label_key: EVIL },
    { key: 'monitor', area: 'biomed', label_key: '' },
    { key: 'laser', area: 'printer', label_key: '' },
    { key: EVIL, area: 'it', label_key: EVIL },
    { key: 'x', area: 'not-an-area', label_key: '' },
];
const ITEM = {
    mac: MAC.toLowerCase(), ip: '10.0.0.9', hostname: EVIL, vendor: EVIL, category: EVIL, confidence: 82,
    evidence: ['port 554 RTSP + vendor Hikvision → camera', EVIL], proposed_area: 'iot', proposed_type: 'camera', manual: false,
};
function baseAnswers() {
    answers = {
        'GET /api/hardware/new': url => ok({
            items: url.includes('page=1&') ? [{ mac: '11:22:33:44:55:66', ip: '10.0.0.1' }] : [ITEM], total: 101,
        }),
        'GET /api/hardware/types': ok({ types: TYPES }),
        'GET /api/fleet/sectors': ok({ sectors: [{ ID: 4, Nome: EVIL, Icona: '🏥' }] }),
        'GET /api/fleet/sectors/4/rooms': ok({ rooms: [{ id: 9, name: EVIL }] }),
    };
}

// Balanced tags, and the depth at which each id opens: every pane must sit inside .hwt-window.
const VOID = new Set(['input', 'br', 'img', 'hr', 'meta', 'link']);
function structure(html) {
    const stack = [];
    const depthOf = {};
    for (const m of html.matchAll(/<(\/?)([a-z][a-z0-9]*)\b([^>]*)>/gi)) {
        const [, closing, tag] = m;
        const name = tag.toLowerCase();
        if (closing) {
            assert.strictEqual(stack.pop(), name, `</${name}> closes the wrong element`);
            continue;
        }
        const id = m[3].match(/\bid="([^"]+)"/);
        if (id) depthOf[id[1]] = stack.length;
        if (!VOID.has(name)) stack.push(name);
    }
    assert.strictEqual(stack.length, 0, 'every element is closed');
    return depthOf;
}

function assertSafe(html, label) {
    assert.ok(!html.includes(EVIL), `${label}: a hostile value reaches the markup unescaped`);
    assert.ok(!/<script/i.test(html), `${label}: no script`);
    assert.ok(!/\son[a-z]+=/i.test(html.split(escapeHTML(EVIL)).join('')), `${label}: no inline handler`);
    assert.ok(!/\sstyle=/i.test(html), `${label}: no inline style`);
    assert.ok(!/type=["']?password/i.test(html), `${label}: no password field`);
}

(async () => {
    // ---- shapes ------------------------------------------------------------------------------------
    assert.strictEqual(A.normalMac('aa-bb-cc-dd-ee-0f'), MAC);
    for (const bad of ['', 'GEN-1', '00:11:22:33:44', EVIL]) assert.strictEqual(A.normalMac(bad), '', bad);
    const item = A.item(Object.assign({}, ITEM, { proposed_area: 'mars', confidence: 140 }));
    assert.strictEqual(item.proposedArea, '', 'an area this build does not know is not proposed');
    assert.strictEqual(item.confidence, 100);
    assert.deepStrictEqual(A.AREAS, ['it', 'iot', 'ot', 'biomed', 'printer', 'snmp', 'exception']);
    assert.strictEqual(A.typeEntry({ key: 'x', area: 'mars' }).area, '');

    // ---- a scanned device: proposal, seven areas, escaping, panes ------------------------------------
    baseAnswers();
    await HT.open({ ip: '10.0.0.9', mac: MAC, hostname: EVIL, vendor: EVIL });
    assert.strictEqual(HT.state.area, 'iot', 'the proposed area is pre-selected');
    assert.strictEqual(HT.state.form.type, 'camera', 'the proposed type is pre-selected');
    assert.strictEqual(elements['modal-overlay'].style.display, 'flex');
    assert.ok(calls.some(c => c.url.includes('page=2')), 'the list is walked until the device is found');
    let html = elements['modal-content-area'].innerHTML;
    assertSafe(html, 'scanned device');
    assert.ok(html.includes(escapeHTML(EVIL)), 'the hostile name is shown, escaped');
    for (const area of A.AREAS) {
        assert.ok(html.includes(`data-area="${area}"`), `area ${area} is offered`);
        assert.ok(html.includes(escapeHTML(t(A.AREA_INFO[area][1]))), `area ${area} has its text`);
    }
    assert.strictEqual((html.match(/class="hwt-area[ "]/g) || []).length, 7, 'exactly seven areas');
    assert.ok(/class="hwt-area is-active" aria-checked="true" data-area="iot"/.test(html), 'IoT is the selected area');
    assert.ok(html.includes(escapeHTML(t('hardware_triage.area.proposed'))));
    assert.ok(html.includes('port 554 RTSP + vendor Hikvision → camera'), 'the evidence is shown');
    assert.ok(html.includes(escapeHTML(t('hardware_triage.guess.confidence_value', { n: 82 }))));
    assert.ok(html.includes('hwt-confidence-high'));
    assert.ok(html.includes(escapeHTML(t('iot.category.camera'))), 'the IoT type list uses the category texts');
    let depth = structure(html);
    assert.strictEqual(depth['hwt-window'], 0, 'the window is the outer element');
    for (const pane of ['hwt-device', 'hwt-guess', 'hwt-areas', 'hwt-form']) {
        assert.ok(depth[pane] >= 1, `${pane} sits inside the window`);
    }

    // every area's form is well formed and escaped; the place pickers only for IT, biomed, printer
    HT.state.rooms = [{ id: 9, name: EVIL }];
    for (const area of A.AREAS) {
        HT.pickArea(area);
        html = elements['modal-content-area'].innerHTML;
        assertSafe(html, `area ${area}`);
        depth = structure(html);
        assert.ok(depth['hwt-form'] >= 1 && depth['hwt-name'] > depth['hwt-form'], `${area}: the form sits inside the window`);
        assert.strictEqual(!!depth['hwt-sector'], A.PLACE_AREAS.includes(area), `${area}: department picker`);
        assert.strictEqual(!!depth['hwt-type'], A.typesFor(HT.state.types, area).length > 0, `${area}: type list`);
    }
    HT.pickArea('mars');
    assert.strictEqual(HT.state.area, 'exception', 'an unknown area is ignored');

    // ---- confirm: the body of each area --------------------------------------------------------------
    async function confirmAs(area, form, extra) {
        baseAnswers();
        Object.assign(answers, extra || {});
        await HT.open({ ip: '10.0.0.9', mac: MAC, hostname: 'cam-1', vendor: 'Hikvision' });
        HT.pickArea(area);
        Object.assign(HT.state.form, form);
        calls.length = 0;
        await HT.confirm();
        return calls.filter(c => c.method !== 'GET');
    }
    const assignPath = `/api/hardware/new/${PATH_MAC}/assign`;
    const ALLOWED = ['area', 'type', 'name', 'department_id', 'room_id', 'notes'];
    const assigned = (id, prefill) => ({ [`POST ${assignPath}`]: ok({ status: 'assigned', area: 'x', id, prefill }) });

    let sent = await confirmAs('it', { type: 'pc', name: ' PC 1 ', sectorId: '4', roomId: '9', notes: 'desk' }, assigned(17, null));
    assert.deepStrictEqual(sent.map(c => c.method + ' ' + c.url), [`POST ${assignPath}`]);
    assert.deepStrictEqual(sent[0].body, { area: 'it', type: 'pc', name: 'PC 1', department_id: 4, room_id: 9, notes: 'desk' });
    assert.ok(Object.keys(sent[0].body).every(k => ALLOWED.includes(k)), 'only the fields of the API shape');
    assert.ok(HT.state.done && HT.state.done.area === 'it');
    assertSafe(elements['modal-content-area'].innerHTML, 'done');

    sent = await confirmAs('exception', { name: 'cam-1' }, assigned(null, null));
    assert.deepStrictEqual(sent[0].body, { area: 'exception', type: '', name: 'cam-1' }, 'no department for an exception');

    // IoT: one call, the sorting confirms the category in its own transaction
    sent = await confirmAs('iot', { type: 'camera', name: 'cam-1' }, assigned(null, null));
    assert.deepStrictEqual(sent.map(c => c.method + ' ' + c.url), [`POST ${assignPath}`]);
    assert.deepStrictEqual(sent[0].body, { area: 'iot', type: 'camera', name: 'cam-1' });

    let card = null;
    Omnia.biomed = { card: { openNew: defaults => { card = defaults; } } };
    sent = await confirmAs('biomed', { type: 'monitor', name: 'Monitor 3', sectorId: '4', roomId: '9' }, assigned(31, null));
    assert.deepStrictEqual(sent[0].body, { area: 'biomed', type: 'monitor', name: 'Monitor 3', department_id: 4, room_id: 9 });
    assert.deepStrictEqual(card, { hardware_id: 31, sector_id: 4, room_id: 9, name: 'Monitor 3' }, 'the biomedical card opens for the new row');

    // SNMP: the existing form opens and gets the server's prefill; credentials are never sent
    let opened = null;
    windowMock.loadView = async view => { opened = view; };
    windowMock.hideModalOverlay = () => { elements['modal-overlay'].style.display = 'none'; };
    Omnia.snmp = { openForm: id => { assert.strictEqual(id, null); element('snmp-form-ip'); element('snmp-form-name'); } };
    sent = await confirmAs('snmp', { name: 'switch-1' }, assigned(null, { address: '10.0.0.9', name: 'switch-1' }));
    assert.deepStrictEqual(sent[0].body, { area: 'snmp', type: '', name: 'switch-1' });
    assert.strictEqual(opened, 'snmp');
    assert.strictEqual(elements['snmp-form-ip'].value, '10.0.0.9');
    assert.strictEqual(elements['snmp-form-name'].value, 'switch-1');
    assert.strictEqual(elements['modal-overlay'].style.display, 'none');
    // without the SNMP form on screen the window says what to do by hand
    delete elements['snmp-form-ip'];
    Omnia.snmp = { openForm: () => {} };
    await confirmAs('snmp', { name: 'switch-1' }, assigned(null, { address: EVIL, name: 'switch-1' }));
    html = elements['modal-content-area'].innerHTML;
    assertSafe(html, 'snmp by hand');
    assert.ok(html.includes(escapeHTML(t('hardware_triage.done.snmp_by_hand', { address: EVIL }))));

    // ---- checks before sending, refusals ------------------------------------------------------------
    sent = await confirmAs('biomed', { type: 'monitor', name: 'M', sectorId: '' });
    assert.strictEqual(sent.length, 0, 'biomedical needs a department');
    assert.strictEqual(HT.state.error, t('hardware_triage.error.department_required'));
    sent = await confirmAs('it', { type: '', name: 'PC' });
    assert.strictEqual(sent.length, 0, 'a type is needed where the area has types');
    sent = await confirmAs('it', { type: 'pc', name: '  ' });
    assert.strictEqual(HT.state.error, t('hardware_triage.error.name_required'));

    for (const code of ['invalid_area', 'invalid_type', 'already_registered', 'not_found', 'storage']) {
        await confirmAs('it', { type: 'pc', name: 'PC' }, { [`POST ${assignPath}`]: refused(code === 'not_found' ? 404 : 400, code) });
        const key = `hardware_triage.error.${code}`;
        assert.ok(key in EN, `refusal ${code} has a text`);
        assert.strictEqual(HT.state.error, t(key), `refusal ${code} shows its text`);
        assert.strictEqual(HT.state.done, null);
        assert.strictEqual(HT.state.busy, false);
    }
    await confirmAs('it', { type: 'pc', name: 'PC' }, { [`POST ${assignPath}`]: refused(403, 'forbidden_level') });
    assert.strictEqual(HT.state.error, t('hardware_triage.error.forbidden'));
    // the IoT sorting refused: the text of the code is shown
    await confirmAs('iot', { type: 'camera', name: 'cam' }, { [`POST ${assignPath}`]: refused(422, 'category_not_iot') });
    assert.strictEqual(HT.state.error, t('hardware_triage.error.category_not_iot'));

    // "already registered" says where (session 4g): {detail: "already_registered", area}, a button opens that page
    const PLACES = { inventory: 'inventario-hardware', exception: 'scanner-lan', iot: 'dispositivi-smart', ot: 'macchinari-ot', snmp: 'snmp' };
    const pages = [];
    const before = { loadView: windowMock.loadView, hideModalOverlay: windowMock.hideModalOverlay };
    let allowedView = () => true;
    windowMock.loadView = (view, title) => pages.push([view, title]);
    windowMock.hideModalOverlay = () => pages.push(['closed']);
    Omnia.access = { canOpenView: view => allowedView(view) };
    const already = area => ({ [`POST ${assignPath}`]: { ok: false, status: 409, data: area === undefined ? { detail: 'already_registered' } : { detail: 'already_registered', area } } });
    for (const [area, view] of Object.entries(PLACES)) {
        await confirmAs('it', { type: 'pc', name: 'PC' }, already(area));
        assert.strictEqual(HT.state.error, t(`hardware_triage.error.already_in.${area}`), `${area}: the text names the area`);
        html = elements['modal-content-area'].innerHTML;
        assert.ok(html.includes('id="hwt-open-place"') && html.includes('data-on-click="Omnia.hardwareTriage.openPlace"'), `${area}: a button opens the page`);
        pages.length = 0;
        HT.openPlace();
        assert.deepStrictEqual(pages.map(o => o[0]), ['closed', view], `${area}: the window closes and ${view} opens`);
    }
    assert.strictEqual(EN['hardware_triage.error.already_in.iot'], 'This device is already registered among the smart devices (IoT).');
    // no area, an unknown one or a page the user may not open: today's text, no button
    for (const area of [undefined, EVIL, 'it']) {
        await confirmAs('it', { type: 'pc', name: 'PC' }, already(area));
        assert.strictEqual(HT.state.error, t('hardware_triage.error.already_registered'), `fallback text for ${area}`);
        html = elements['modal-content-area'].innerHTML;
        assert.ok(!html.includes('hwt-open-place') && !html.includes('<img src=x'), `no button for ${area}`);
    }
    allowedView = view => view !== 'dispositivi-smart';
    await confirmAs('it', { type: 'pc', name: 'PC' }, already('iot'));
    assert.strictEqual(HT.state.error, t('hardware_triage.error.already_in.iot'));
    assert.ok(!elements['modal-content-area'].innerHTML.includes('hwt-open-place'), 'no button to a page outside the user\'s areas');
    pages.length = 0;
    HT.openPlace();
    assert.deepStrictEqual(pages, [], 'nothing opens');
    // another error replaces the refusal: its button goes away
    allowedView = () => true;
    await confirmAs('it', { type: 'pc', name: 'PC' }, already('ot'));
    HT.pickArea('it');
    HT.state.error = t('hardware_triage.error.name_required');
    pages.length = 0;
    HT.openPlace();
    assert.deepStrictEqual(pages, [], 'a stale place is not pages');
    delete Omnia.access;
    Object.assign(windowMock, before);

    for (const lang of ['it', 'de', 'fr', 'es']) {
        const other = {};
        new Function('window', read(`frontend/js/locales/${lang}.js`))(other);
        for (const key of Object.keys(EN).filter(k => k.startsWith('hardware_triage.'))) {
            assert.ok(other.omniaLocales[lang][key], `${lang}: ${key}`);
        }
    }

    // ---- a device typed by hand ---------------------------------------------------------------------
    baseAnswers();
    calls.length = 0;
    await HT.open({});
    assert.strictEqual(HT.state.mode, 'manual');
    assert.ok(!calls.some(c => c.url.startsWith('/api/hardware/new')), 'nothing to look up without a MAC');
    html = elements['modal-content-area'].innerHTML;
    assertSafe(html, 'manual');
    assert.ok(html.includes('id="hwt-mac"') && html.includes('id="hwt-ip"'));
    assert.strictEqual((html.match(/class="hwt-area[ "]/g) || []).length, 7);
    assert.strictEqual(HT.state.area, '', 'no area is proposed for a device typed by hand');
    HT.pickArea('it');
    Object.assign(HT.state.form, { mac: 'bad', type: 'pc', name: 'PC' });
    await HT.confirm();
    assert.strictEqual(HT.state.error, t('hardware_triage.error.invalid_mac'));
    answers[`POST ${assignPath}`] = ok({ status: 'assigned', area: 'it', id: 5, prefill: null });
    Object.assign(HT.state.form, { mac: 'aa-bb-cc-dd-ee-0f', ip: '10.0.0.20' });
    calls.length = 0;
    await HT.confirm();
    assert.deepStrictEqual(calls[0].body, { area: 'it', type: 'pc', name: 'PC', ip: '10.0.0.20' }, 'a hand-typed device also sends its IP');

    // ---- opened from a hospital department and room: both preselected, Biomedical proposed ---------
    baseAnswers();
    answers['GET /api/fleet/sectors'] = ok({ sectors: [{ ID: 4, Nome: 'ICU', Icona: '🏥', facility_type: 'healthcare' }, { ID: 5, Nome: 'Dock', Icona: '📦', facility_type: 'logistics' }, { ID: 6, Nome: 'Uffici', Icona: '🏢', facility_type: 'universal' }] });
    answers['GET /api/hardware/types'] = ok({ types: [
        { key: 'pc', area: 'it', label_key: '', presets: [] }, { key: 'scanner', area: 'it', label_key: '', presets: ['logistics'] },
        { key: 'pump', area: 'biomed', label_key: '', presets: ['healthcare'] }, { key: 'cart', area: 'it', label_key: '', presets: ['healthcare'] },
    ] });
    await HT.open({ department_id: 4, room_id: 9 });
    assert.strictEqual(HT.state.form.sectorId, '4');
    assert.strictEqual(HT.state.form.roomId, '9');
    assert.strictEqual(HT.state.area, 'biomed', 'a hospital department proposes Biomedical');
    html = elements['modal-content-area'].innerHTML;
    assert.ok(/data-area="biomed"[^>]*>[\s\S]*?hwt-badge/.test(html), 'Biomedical carries the proposed badge');
    await HT.open({ department_id: 5 });
    assert.strictEqual(HT.state.area, 'it', 'any other department proposes the IT inventory');
    html = elements['modal-content-area'].innerHTML;
    assert.ok(html.indexOf('value="scanner"') < html.indexOf('value="pc"'), 'the types of the department kind come first');
    await HT.open({ department_id: 6 });
    assert.strictEqual(HT.state.area, '', 'a department made by hand (universal) proposes nothing');
    await HT.open({ department_id: 77 });
    assert.strictEqual(HT.state.form.sectorId, '', 'an unknown department is not preselected');

    // ---- typed by hand: a MAC seen in a scan reopens with the proposal; identify by IP ------------
    baseAnswers();
    await HT.open({});
    Object.assign(HT.state.form, { ip: '10.0.0.9' });
    await HT.lookupMac('aa:bb:cc:dd:ee:0f');
    assert.strictEqual(HT.state.mode, 'scan', 'a MAC in the new list brings its proposal');
    assert.strictEqual(HT.state.area, 'iot');
    await HT.open({});
    answers['GET /api/hardware/new'] = ok({ items: [], total: 0 });
    await HT.lookupMac('00:11:22:33:44:55');
    assert.strictEqual(HT.state.mode, 'manual', 'an unknown MAC stays typed by hand');
    calls.length = 0;
    await HT.identifyIp();
    assert.strictEqual(HT.state.identify, t('hardware_triage.identify.ip_required'));
    assert.strictEqual(calls.length, 0, 'no request without a valid IP');
    elements['hwt-ip'] = { id: 'hwt-ip', value: '10.0.0.30' };
    answers['POST /api/fleet/assets/fingerprint-ip'] = ok({ recognised: true, category: 'camera', vendor: 'Axis', model: EVIL, confidence: 77 });
    await HT.identifyIp();
    assert.deepStrictEqual(calls.map(c => c.body), [{ ip: '10.0.0.30' }]);
    assert.ok(HT.state.identify.includes('77/100') && HT.state.form.name.startsWith('Axis'));
    assertSafe(elements['modal-content-area'].innerHTML, 'identify');
    answers['POST /api/fleet/assets/fingerprint-ip'] = { ok: false, status: 409, data: { code: 'sensitive_network' } };
    await HT.identifyIp();
    assert.strictEqual(HT.state.identify, t('hardware_triage.identify.sensitive'));
    answers['POST /api/fleet/assets/fingerprint-ip'] = ok({ recognised: false });
    await HT.identifyIp();
    assert.strictEqual(HT.state.identify, t('hardware_triage.identify.not_recognised'));
    delete elements['hwt-ip'];

    // an answer that does not load still opens the window, with a notice
    answers = { 'GET /api/hardware/new': refused(500, 'storage'), 'GET /api/hardware/types': refused(500, 'storage'), 'GET /api/fleet/sectors': ok({ sectors: [] }) };
    await HT.open({ mac: MAC, hostname: EVIL });
    html = elements['modal-content-area'].innerHTML;
    assertSafe(html, 'load error');
    assert.ok(html.includes(escapeHTML(t('hardware_triage.error.load'))));
    assert.strictEqual((html.match(/class="hwt-area[ "]/g) || []).length, 7);

    console.log('OK: new hardware window (areas, escaping, panes, confirm bodies, refusals)');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
