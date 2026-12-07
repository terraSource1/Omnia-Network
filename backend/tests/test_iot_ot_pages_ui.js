// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Smart devices (IoT) and industrial machines (OT) easy to find (session 4g):
//   - "Dispositivi smart (IoT)" is a menu entry right after "Macchinari industriali (OT)", in the
//     hardware inventory area, and the inventory only links to it (the section is mounted once);
//   - each page says in one sentence what belongs there and links to the other; the empty OT page
//     points to the smart devices;
//   - the texts exist in IT, DE, EN, FR, ES (the IT ones are the user's words);
//   - the logo / company name panel is gone from Configurazione; the branding is still read.
//
//   node backend/tests/test_iot_ot_pages_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LOCALES = Object.fromEntries(LANGS.map(lang => [lang, loadLocale(lang)]));
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
global.tOpt = () => '';
const E = key => escapeHTML(t(key));
const viewArgs = (view, titleKey) => escapeHTML(JSON.stringify([view, t(titleKey)]));

// ---------------------------------------------------------------- texts
const IT = LOCALES.it;
assert.strictEqual(IT['ot.nav'], 'Macchinari industriali (OT)');
assert.strictEqual(IT['ot.title'], 'Macchinari industriali (OT)');
assert.strictEqual(IT['iot.title'], 'Dispositivi smart (IoT)');
assert.strictEqual(`${IT['ot.scope_hint']} ${IT['ot.scope_link']}`,
    'Qui solo PLC, inverter e pannelli di linea. TV, Fire Stick e telecamere sono in Dispositivi smart →');
assert.strictEqual(`${IT['iot.scope_hint']} ${IT['iot.scope_link']}`,
    'TV, telecamere, assistenti vocali, prese smart. I macchinari di produzione sono in Macchinari industriali →');
const NEW_KEYS = ['ot.scope_hint', 'ot.scope_link', 'ot.empty_smart_hint', 'iot.scope_hint', 'iot.scope_link', 'fleet.inventory.iot_moved',
    'hardware_triage.error.already_in.inventory', 'hardware_triage.error.already_in.exception', 'hardware_triage.error.already_in.iot',
    'hardware_triage.error.already_in.ot', 'hardware_triage.error.already_in.snmp', 'hardware_triage.error.open_area'];
for (const lang of LANGS) {
    for (const key of NEW_KEYS) assert.ok(LOCALES[lang][key], `${lang}: ${key}`);
    assert.ok(LOCALES[lang]['hardware_triage.error.open_area'].includes('{page}'), `${lang}: the button names the page`);
    assert.strictEqual(LOCALES[lang]['ot.nav'], LOCALES[lang]['ot.title'], `${lang}: menu and title say the same`);
}
assert.strictEqual(IT['hardware_triage.error.already_in.iot'], 'Questo dispositivo è già registrato tra i dispositivi smart (IoT).');

// ---------------------------------------------------------------- menu, router, areas
global.window = { currentLang: 'en', canDo: () => true };
global.localStorage = { getItem: () => null, setItem: () => {} };
global.document = { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] };
global.Omnia = { access: {}, nav: {} };
new Function(read('frontend/js/navigation.js'))();
const items = Omnia.nav.menuItems();
const keys = items.map(item => item.key);
const ot = keys.indexOf('macchinari-ot');
assert.ok(ot >= 0 && keys[ot + 1] === 'dispositivi-smart', 'the IoT entry comes right after the OT entry');
const iotItem = items[ot + 1];
assert.deepStrictEqual([iotItem.action, iotItem.label, iotItem.title, iotItem.visible], ['dispositivi-smart', t('iot.title'), t('iot.title'), true]);
assert.strictEqual(items[ot].label, 'Industrial machines (OT)');

const router = read('frontend/js/router.js');
const openViews = router.match(/const openFleetViews = \[([\s\S]*?)\];/)[1];
assert.ok(openViews.includes("'dispositivi-smart'"), 'every user with the area may open the IoT page');
assert.ok(/view === 'dispositivi-smart'[\s\S]{0,400}Omnia\.iot\.devices\.renderView\(content\)/.test(router), 'the router opens the IoT page');
const inventoryArea = read('frontend/js/core_session.js').match(/'inventario-hardware': \[([^\]]*)\]/)[1];
assert.ok(inventoryArea.includes("'dispositivi-smart'"), 'the IoT page is in the hardware inventory area (/api/iot/ on the server)');

const inventory = read('frontend/js/views/fleet_inventory.js');
assert.ok(!inventory.includes('iot-section-slot') && !inventory.includes('Omnia.iot.devices.mount'), 'the inventory no longer mounts the IoT section');
assert.ok(/id="inventory-iot-link"[\s\S]{0,300}'dispositivi-smart'/.test(inventory), 'the inventory links to the IoT page');
assert.ok(read('frontend/js/views/maintenance_api.js').includes("iot: ['dispositivi-smart', 'iot.title']"), 'maintenance opens the IoT page');

// ---------------------------------------------------------------- the two pages
(async () => {
    const calls = [];
    Omnia.api = { get: async url => { calls.push(url); return url === '/api/ot/assets' ? { assets: [], max_rows: 500 } : { devices: [], probes_enabled: true }; } };
    global.window.Omnia = Omnia;
    for (const file of ['iot_labels', 'iot_devices', 'ot_inventory']) new Function('window', read(`frontend/js/views/${file}.js`))(global.window);
    global.renderOtInventoryView = global.window.renderOtInventoryView;

    const slot = () => {
        const children = {};
        return { innerHTML: '', children, querySelector: sel => children[sel] || (children[sel] = { innerHTML: '', querySelector: () => null }) };
    };
    const page = slot();
    const content = { innerHTML: '', firstElementChild: page };
    await Omnia.iot.devices.renderView(content);
    assert.strictEqual(content.innerHTML, '<div class="iot-page"></div>');
    assert.ok(page.innerHTML.includes(`📡 ${E('iot.title')}`), 'IoT page title');
    assert.ok(page.innerHTML.includes(E('iot.scope_hint')) && page.innerHTML.includes(E('iot.scope_link')), 'IoT page says what belongs there');
    assert.ok(page.innerHTML.includes(`data-on-click="loadView" data-args="${viewArgs('macchinari-ot', 'ot.title')}"`), 'IoT page links to the OT page');
    assert.ok(calls.includes('/api/iot/devices'));

    const root = { isConnected: true, innerHTML: '', querySelector: () => null };
    await renderOtInventoryView(root);
    const smart = `data-on-click="loadView" data-args="${viewArgs('dispositivi-smart', 'iot.title')}">${E('ot.scope_link')}</button>`;
    assert.ok(root.innerHTML.includes(`<h2>${E('ot.title')}</h2>`), 'OT page title');
    assert.ok(root.innerHTML.includes(`${E('ot.scope_hint')} <button type="button" class="vuln-link" ${smart}`), 'OT page says what belongs there');
    assert.ok(root.innerHTML.includes(E('ot.empty')) && root.innerHTML.includes(`${E('ot.empty_smart_hint')} <button type="button" class="vuln-link" ${smart}`),
        'the empty OT page points to the smart devices');

    // ---------------------------------------------------------------- no branding panel
    const system = read('frontend/js/views/settings_system.js');
    for (const gone of ['branding-settings-card', 'company-logo-file', 'saveCompanyName', 'uploadCompanyLogo', 'resetCompanyLogo', '/api/system/branding']) {
        assert.ok(!system.includes(gone), `settings_system.js: ${gone} is gone`);
    }
    assert.ok(!read('frontend/js/views/settings.js').includes('loadBrandingInSettings'));
    assert.ok(!('settings.system.company_identity_corporate_logo' in EN) && !('settings.system.upload_new_company_logo' in EN), 'its texts are gone');
    const frontendFiles = dir => fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap(entry => {
        const rel = `${dir}/${entry.name}`;
        if (entry.isDirectory()) return entry.name === 'vendor' || entry.name === 'locales' ? [] : frontendFiles(rel);
        return /\.(js|html)$/.test(entry.name) ? [rel] : [];
    });
    for (const file of frontendFiles('frontend')) {
        assert.ok(!/branding\/(logo|name)/.test(read(file)), `${file}: no call to the removed branding routes`);
    }
    assert.ok(read('frontend/js/core_session.js').includes("Omnia.api.get('/api/system/branding')"), 'the branding is still applied');
    assert.ok(read('frontend/js/login_page.js').includes("fetch('/api/system/branding')"), 'the login page still reads it');

    console.log('OK: IoT and OT pages (menu, links, texts), no branding panel');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
