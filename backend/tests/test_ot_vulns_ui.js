// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// OT machine vulnerabilities UI (frontend/js/views/ot_vulns.js) and the CISA ICS advisory
// references (frontend/js/views/vuln_advisories.js), session 19e C. Static render with mocked API
// answers: every value a device, user or feed controls is escaped; links only for well-formed
// CVE and advisory ids; KEV marked; probable findings marked with the "check the firmware"
// advice; missing fields named; no password field and no inline style; the OT inventory opens
// the panel; the vulnerability settings send the CISA switch; every new key and the server
// message exist in all 5 languages with the same placeholders.
//
//   node backend/tests/test_ot_vulns_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const EN = loadLocale('en');
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const EVIL = '<img src=x onerror=alert(1)>';
const calls = [];
let answers = {};
global.Omnia = {
    api: { get: async url => { calls.push(url); if (answers[url] instanceof Error) throw answers[url]; return answers[url] === undefined ? null : answers[url]; } },
};
const windowMock = { t: global.t };
const realDebug = console.debug;
console.debug = () => {};

// the badge's level check without a DOM (customElements missing: the module returns early)
Omnia.components = { severityBadge: { levelOf: raw => (['critical', 'high', 'medium', 'low', 'info'].includes(String(raw || '').toLowerCase()) ? String(raw).toLowerCase() : 'info') } };
new Function('window', read('frontend/js/views/vuln_advisories.js'))(windowMock);
new Function('window', read('frontend/js/views/ot_vulns.js'))(windowMock);

const ADVISORY = {
    id: 'ICSA-99-004-01', title: 'Example Automation PLC-500', published: '2099-01-04',
    products: [{ vendor: 'Example Automation', product: 'PLC-500', versions: '<V2.9.4, 3.0.0' }, { vendor: EVIL, product: EVIL, versions: EVIL }],
    products_more: 2,
};
const FULL = {
    identified: true,
    missing: ['version', EVIL],
    lists_downloaded: true,
    checked_at: 1,
    not_identified: [],
    items: [
        { cve_id: 'CVE-2099-5001', severity: 'CRITICAL', cvss: 9.8, kev: true, fixed: '2.9.4', probable: false, product: 'siemens simatic_s7-1500_firmware', version: '2.8.3', advisories: [ADVISORY, { id: 'ICSMA-99-011-01', title: 'Medical', products: [] }] },
        { cve_id: EVIL, severity: EVIL, cvss: EVIL, kev: false, fixed: EVIL, probable: false, product: EVIL, version: EVIL, advisories: [{ id: EVIL, title: EVIL, products: [] }] },
        { cve_id: 'CVE-2099-5003', severity: 'HIGH', cvss: null, kev: false, fixed: '', probable: true, product: 'x', version: '', advisories: [] },
    ],
};

function container() {
    return { innerHTML: '', isConnected: true };
}

async function render(id, answer) {
    answers = { [`/api/ot/assets/${id}/vulns`]: answer };
    calls.length = 0;
    const slot = container();
    await Omnia.ot.vulns.render(slot, id);
    return slot.innerHTML;
}

(async () => {
    assert.strictEqual(typeof Omnia.ot.vulns.render, 'function');
    assert.strictEqual(typeof Omnia.vuln.advisories.html, 'function');
    const html = await render(5, FULL);
    assert.deepStrictEqual(calls, ['/api/ot/assets/5/vulns']);
    assert(!html.includes('<img'), 'every value escaped');
    assert(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'shown as text');
    assert(!/style\s*=/.test(html), 'no inline style');
    assert(!/type="password"/.test(html));
    // NVD link only for a CVE id
    assert(html.includes('href="https://nvd.nist.gov/vuln/detail/CVE-2099-5001"'));
    assert.strictEqual((html.match(/href="https:\/\/nvd\.nist\.gov/g) || []).length, 2, 'no link for the bad id');
    // advisories: ICSA and ICSMA pages, never a link for a bad id, products in the tooltip
    assert(html.includes('href="https://www.cisa.gov/news-events/ics-advisories/icsa-99-004-01"'));
    assert(html.includes('href="https://www.cisa.gov/news-events/ics-medical-advisories/icsma-99-011-01"'));
    assert.strictEqual((html.match(/href="https:\/\/www\.cisa\.gov/g) || []).length, 2, 'no link for the bad advisory id');
    assert(html.includes(EN['vuln.cisa_advisory'].replace('{id}', 'ICSA-99-004-01')));
    assert(html.includes('Example Automation PLC-500 (&lt;V2.9.4, 3.0.0)'), 'products and versions in the tooltip');
    assert(html.includes(EN['vuln.cisa_advisory_more'].replace('{n}', '2')));
    // badge, KEV, order, probable, fixed version, missing fields
    assert(html.includes('<omnia-severity-badge level="critical" kev>'));
    assert(html.includes('<omnia-severity-badge level="info">'));
    assert(html.includes('<omnia-severity-badge level="high">'));
    assert(html.indexOf('CVE-2099-5001') < html.indexOf('CVE-2099-5003'), 'server order (KEV first) kept');
    assert(html.includes('vuln-row-kev') && html.includes('9.8'));
    assert(html.includes(EN['ot_vulns.probable']) && html.includes(EN['ot_vulns.check_version']));
    assert(html.includes('<code>2.9.4</code>') && html.includes(EN['vuln.fixed_unknown']));
    assert(html.includes(EN['ot_vulns.missing_fields'].replace('{fields}', EN['ot_vulns.missing.version'])), 'unknown missing codes dropped');
    assert(html.includes(EN['ot_vulns.local_only']));

    // empty answers explain why
    assert((await render(6, { identified: true, missing: [], items: [], lists_downloaded: true })).includes(EN['ot_vulns.none_found']));
    assert((await render(7, { identified: false, missing: ['vendor', 'model', 'version'], items: [], lists_downloaded: true })).includes(EN['ot_vulns.not_identified']));
    const noLists = await render(8, { identified: false, missing: [], items: [], lists_downloaded: false });
    assert(noLists.includes(EN['ot_vulns.no_lists']) && !noLists.includes(EN['ot_vulns.check_version']));
    // a bad id: no request; a failed load: an alert
    assert.strictEqual(await render('abc', FULL), '');
    assert.deepStrictEqual(calls, []);
    const failed = await render(9, new Error('boom'));
    assert(failed.includes(EN['vuln.load_error']) && failed.includes('role="alert"'));

    // an older answer never overwrites a newer one
    const slot = container();
    let release;
    answers = { '/api/ot/assets/11/vulns': { identified: true, missing: [], items: [], lists_downloaded: true } };
    const plainGet = Omnia.api.get;
    Omnia.api.get = url => (url.endsWith('/10/vulns') ? new Promise(r => { release = () => r(FULL); }) : plainGet(url));
    const first = Omnia.ot.vulns.render(slot, 10);
    await Omnia.ot.vulns.render(slot, 11);
    release();
    await first;
    Omnia.api.get = plainGet;
    assert(slot.innerHTML.includes(EN['ot_vulns.none_found']), 'the newer machine stays shown');

    // the other views show the advisories too
    assert(Omnia.vuln.advisories.html({ advisories: [] }) === '' && Omnia.vuln.advisories.html({}) === '');
    for (const file of ['frontend/js/views/vuln_detail.js', 'frontend/js/views/biomed_vulns.js', 'frontend/js/views/ot_vulns.js']) {
        assert(read(file).includes('Omnia.vuln.advisories.html(f)'), `${file} shows the advisories`);
    }
    // the OT inventory opens the panel; the settings send the CISA switch
    const inventory = read('frontend/js/views/ot_inventory.js');
    assert(inventory.includes('data-on-click="Omnia.ot.toggleVulns"') && inventory.includes('Omnia.ot.vulns.render(slot, state.open)'));
    assert(/toggleVulns\s*\}\);/.test(inventory), 'the handler is exported');
    assert(read('frontend/js/views/vuln_settings.js').includes('cisa_ics_enabled: !!(cisaIcs && cisaIcs.checked)'));
    assert(read('frontend/js/views/vuln_view.js').includes("ot: 'vuln.kind.ot'"));
    const appJs = read('frontend/app.js');
    assert(appJs.includes("'js/views/ot_vulns.js'") && appJs.includes("'js/views/vuln_advisories.js'"), 'both modules loaded');

    // texts: every key of the modules and the server message in all 5 languages, same placeholders
    const keys = new Set();
    for (const file of ['frontend/js/views/ot_vulns.js', 'frontend/js/views/vuln_advisories.js']) {
        for (const m of read(file).matchAll(/'((?:ot_vulns|vuln)\.[a-z_.]+)'/g)) keys.add(m[1]);
    }
    for (const key of ['ot_vulns.button', 'vuln.settings.cisa_ics', 'vuln.kind.ot', 'threat_title_ot_device_vulnerability', 'server_msg.ot.notice.vulnerability']) keys.add(key);
    assert(keys.size > 15, 'keys found');
    for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
        const locale = loadLocale(lang);
        for (const key of keys) {
            assert(typeof locale[key] === 'string' && locale[key].length > 0, `${lang}: ${key}`);
            const placeholders = s => [...s.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
            assert.strictEqual(placeholders(locale[key]), placeholders(EN[key]), `${lang}: ${key} placeholders`);
        }
    }
    assert(/\{asset\}.*\{ip\}.*\{cve\}/.test(EN['server_msg.ot.notice.vulnerability']));

    console.debug = realDebug;
    console.log('OK: OT vulnerabilities UI and CISA advisory references');
})().catch(e => {
    console.debug = realDebug;
    console.error(e);
    process.exit(1);
});
