// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia sector template wizard for the four sectors (frontend/js/views/hospital_wizard.js and
// hospital_structure.js, session 19e part A), driven with the real template files of
// backend/rules/ shaped like GET /api/fleet/vertical-presets/<sector>/template: per sector the
// three quick choices with their texts, every department ticked on open, each quick choice ticks
// exactly its departments, apply posts to the sector's own route in template order, refusals
// are shown in the sector's words, hostile names are escaped, and Monitor Struttura groups the
// departments of two sectors by area in template order (fetching only the sectors in use).
//
//   node backend/tests/test_sector_templates_ui.js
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
    assert.ok(key in EN, `missing English text ${key}`);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
const SECTORS = ['hospital', 'logistics', 'manufacturing', 'corporate'];

// The answer of the template route: names in English, area keys in their stored form.
function served(sector) {
    const raw = JSON.parse(read(`backend/rules/${sector}_template.json`));
    const stored = key => (sector === 'hospital' ? key : `${sector}:${key}`);
    return {
        status: 'success', version: raw.version, lang: 'en', sets: raw.sets,
        areas: raw.areas.map(a => ({
            key: stored(a.key), name: a.names.en, icon: '🏢',
            departments: a.departments.map(d => ({ key: d.key, name: d.names.en, sets: d.sets, rooms: d.rooms.map(r => ({ key: r.key, name: r.names.en })) })),
        })),
        equipment: raw.equipment.map(e => ({ key: e.key, name: e.names.en, areas: e.areas.map(stored), networked: e.networked })),
    };
}

const calls = [];
let applyAnswer = null;
const api = {
    get: async url => {
        calls.push(['GET', url]);
        const m = url.match(/^\/api\/fleet\/vertical-presets\/([a-z]+)\/template\?lang=en$/);
        return m ? served(m[1]) : null;
    },
    post: async (url, body) => {
        calls.push(['POST', url, body]);
        return applyAnswer;
    },
};

const elements = { 'modal-content-area': { innerHTML: '', querySelectorAll: () => [] }, 'modal-overlay': { style: {} } };
global.document = { getElementById: id => elements[id] || null };
let manager = true;
const windowMock = { currentLang: 'en', canDo: () => manager };
global.window = windowMock;
global.Omnia = { api, status: { isOnline: () => true } };
windowMock.Omnia = global.Omnia;
new Function('window', read('frontend/js/icons.js'))(global); // the views draw their icon buttons with Omnia.icons
for (const file of ['hospital_wizard', 'hospital_structure']) {
    new Function('window', read(`frontend/js/views/${file}.js`))(windowMock);
}
const H = Omnia.hospital;
const W = H.wizard;

(async () => {
    assert.deepStrictEqual(H.sectorKeys, SECTORS, 'the four sectors, in display order');

    for (const sector of SECTORS) {
        const template = served(sector);
        const all = template.areas.flatMap(a => a.departments.map(d => d.key));

        // open: the sector's own template, every department ticked, the quick choice that ticks
        // every department highlighted
        calls.length = 0;
        await W.open(sector);
        assert.deepStrictEqual(calls, [['GET', `/api/fleet/vertical-presets/${sector}/template?lang=en`]], sector);
        assert.strictEqual(W.state.sector, sector);
        assert.deepStrictEqual([...W.state.selected].sort(), [...all].sort(), `${sector}: every department ticked`);
        assert.ok(W.state.preset && template.sets.includes(W.state.preset), `${sector}: a quick choice is highlighted`);
        assert.strictEqual(W.state.preset, W.fullSet(template, template.sets));
        let html = elements['modal-content-area'].innerHTML;
        assert.strictEqual((html.match(/class="hosp-quick-btn/g) || []).length, 3, sector);
        assert.strictEqual((html.match(/class="hosp-quick-btn is-active/g) || []).length, 1, sector);
        assert.ok(!/(hospital|sector_template)\.[a-z_.]+/.test(html.replace(/data-on-[a-z]+="[^"]*"/g, '')), `${sector}: no raw text key in the wizard`);
        assert.strictEqual((html.match(/class="hosp-area"/g) || []).length, template.areas.length, sector);
        const roomTotal = template.areas.flatMap(a => a.departments).reduce((n, d) => n + d.rooms.length, 0);
        assert.deepStrictEqual(W.summary(template, W.state.selected, true), { departments: all.length, rooms: roomTotal });

        // each quick choice ticks exactly its departments
        for (const set of template.sets) {
            W.pick(set);
            const expected = template.areas.flatMap(a => a.departments).filter(d => d.sets.includes(set)).map(d => d.key);
            assert.deepStrictEqual([...W.state.selected].sort(), [...expected].sort(), `${sector} ${set}`);
            assert.strictEqual(W.state.preset, set);
        }
        W.pick('not_a_set');
        assert.strictEqual(W.state.preset, template.sets[2], 'an unknown quick choice changes nothing');

        // apply: the sector's route, keys in template order, the true counts shown
        W.toggleArea(template.areas[0].key, true);
        W.toggleDept(template.areas[0].departments[0].key, false);
        const chosen = all.filter(k => W.state.selected.has(k));
        applyAnswer = { ok: true, data: { status: 'success', sectors_created: 7, sectors_existing: 2, rooms_created: 11 } };
        calls.length = 0;
        await W.apply();
        assert.deepStrictEqual(calls, [['POST', `/api/fleet/vertical-presets/${sector}/apply`, { lang: 'en', departments: chosen, rooms: true }]], sector);
        html = elements['modal-content-area'].innerHTML;
        assert.ok(html.includes('>7<') && html.includes('>2<') && html.includes('>11<'), `${sector}: the true counts`);

        // refusals in the sector's words
        W.state.result = null;
        applyAnswer = { ok: false, data: { detail: 'x', code: 'no_departments' } };
        await W.apply();
        const words = sector === 'hospital' ? 'hospital.wizard' : 'sector_template.wizard';
        assert.strictEqual(W.state.error, t(`${words}.error.no_departments`), sector);
        applyAnswer = { ok: false, data: { detail: 'x', code: 'storage' } };
        await W.apply();
        assert.strictEqual(W.state.error, t('hospital.wizard.error.generic'), sector);
    }

    // the sector words: a warehouse has rooms and zones, the hospital keeps its 19b texts
    await W.open('logistics');
    let html = elements['modal-content-area'].innerHTML;
    assert.ok(html.includes(escapeHTML(t('sector_template.logistics.title'))) && html.includes(escapeHTML(t('sector_template.wizard.intro'))));
    assert.ok(!html.includes(escapeHTML(t('hospital.wizard.intro'))));
    await W.open('hospital');
    html = elements['modal-content-area'].innerHTML;
    assert.ok(html.includes(escapeHTML(t('hospital.wizard.title'))) && html.includes(escapeHTML(t('hospital.wizard.intro'))));
    assert.strictEqual(W.state.preset, 'full', 'the hospital still opens on "Full hospital"');

    // an unknown sector opens nothing
    calls.length = 0;
    await W.open('nope');
    assert.deepStrictEqual(calls, []);
    assert.strictEqual(await H.loadTemplate('nope'), null);

    // hostile names from the server are escaped in every sector's wizard
    for (const sector of SECTORS) {
        const evil = served(sector);
        evil.areas[0].name = EVIL;
        evil.areas[0].departments[0].name = EVIL;
        Object.assign(W.state, { sector, template: evil, selected: new Set([evil.areas[0].departments[0].key]), rooms: true, preset: '', busy: false, result: null, error: EVIL });
        html = W.html();
        assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), `${sector}: names and errors are escaped`);
        manager = false;
        html = W.html();
        assert.ok(!html.includes('Omnia.hospital.wizard.apply'), `${sector}: only managers apply`);
        manager = true;
    }

    // Monitor Struttura: a hospital department and two warehouse departments, grouped by area in
    // template order, sector by sector, "Other" last; only the templates in use are fetched
    const DEPTS = [
        { ID: 1, Nome: EVIL, Codice: 'PICKING', area: 'logistics:outbound', device_count: 0, online_count: 0, devices: [] },
        { ID: 2, Nome: 'Old', Codice: 'OLD', area: null, device_count: 0, online_count: 0, devices: [] },
        { ID: 3, Nome: 'Goods receiving', Codice: 'GOODS_RECEIVING', area: 'logistics:inbound', device_count: 0, online_count: 0, devices: [] },
        { ID: 4, Nome: 'ER', Codice: 'ER', area: 'emergency', device_count: 0, online_count: 0, devices: [] },
        { ID: 5, Nome: 'Stale', Codice: 'X', area: 'logistics:gone', device_count: 0, online_count: 0, devices: [] },
    ];
    const asked = [];
    const realLoad = H.loadTemplate;
    H.loadTemplate = sector => { asked.push(sector); return realLoad(sector); };
    const merged = await H.structure.loadTemplatesFor(DEPTS);
    assert.deepStrictEqual(asked, ['hospital', 'logistics'], 'only the sectors in use, in sector order');
    const groups = H.structure.groupSectors(DEPTS, merged);
    assert.deepStrictEqual(groups.map(g => g.key), ['emergency', 'logistics:inbound', 'logistics:outbound', 'other']);
    assert.deepStrictEqual(groups[3].sectors.map(s => s.ID), [2, 5], 'no area or an unknown one: "Other"');
    html = H.structure.sectorsHtml(DEPTS, merged);
    assert.ok(!html.includes(EVIL), 'department names are escaped');
    assert.ok(html.indexOf('hosp-dept-4') < html.indexOf('hosp-dept-3') && html.indexOf('hosp-dept-3') < html.indexOf('hosp-dept-1'));
    assert.ok(html.includes(t('sector_template.area.count', { count: 1 })) && html.includes(t('hospital.area.count', { count: 1 })));
    assert.strictEqual(H.structure.sectorOfArea('manufacturing:production'), 'manufacturing');
    assert.strictEqual(H.structure.sectorOfArea('wards'), 'hospital');
    assert.strictEqual(H.structure.sectorOfArea(''), null);
    asked.length = 0;
    assert.strictEqual(await H.structure.loadTemplatesFor([DEPTS[1]]), null, 'no area: no template, no header');
    assert.deepStrictEqual(asked, []);
    H.loadTemplate = realLoad;

    // the preset cards open the wizard of their sector
    new Function('window', read('frontend/js/views/vertical_presets_wizard.js'))(windowMock);
    const opened = [];
    const realOpen = W.open;
    W.open = sector => { opened.push(sector); };
    for (const preset of ['healthcare', 'logistics', 'manufacturing', 'corporate', 'unknown']) windowMock.applyVerticalPreset(preset);
    W.open = realOpen;
    assert.deepStrictEqual(opened, ['hospital', 'logistics', 'manufacturing', 'corporate']);

    console.log('OK: sector template wizard and Monitor Struttura grouping for the four sectors');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
