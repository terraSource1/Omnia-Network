// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Biomedical product vulnerabilities UI (frontend/js/views/biomed_vulns.js) and Omnia's first Web
// Component <omnia-severity-badge> (frontend/js/components/omnia_severity_badge.js), session 19b C.
// Static render with mocked API answers: every value a user, device or feed controls is escaped;
// the NVD link only for a well-formed CVE id; KEV marked, probable findings marked with the "check
// the version" advice; missing fields named; no password field and no inline style; the badge
// sets its texts as text (never HTML), falls back to `info` and follows `level`/`kev`; every new
// key and the server messages exist in all 5 languages.
//
//   node backend/tests/test_biomed_vulns_ui.js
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

// --- a minimal custom elements registry and light DOM, enough for the badge --------------------
class FakeElement {
    constructor() {
        this.attributes = new Map();
        this.dataset = {};
        this.children = [];
        this.isConnected = false;
    }
    getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
    hasAttribute(name) { return this.attributes.has(name); }
    setAttribute(name, value) {
        this.attributes.set(name, String(value));
        if (this.constructor.observedAttributes.includes(name)) this.attributeChangedCallback(name, null, String(value));
    }
    removeAttribute(name) {
        this.attributes.delete(name);
        if (this.constructor.observedAttributes.includes(name)) this.attributeChangedCallback(name, null, null);
    }
    replaceChildren(...nodes) { this.children = nodes; }
}
const registry = new Map();
const windowMock = {
    HTMLElement: FakeElement,
    customElements: { get: name => registry.get(name), define: (name, cls) => { assert(!registry.has(name), 'defined once'); registry.set(name, cls); } },
    t: global.t,
};
global.window = windowMock;
global.document = { createElement: tag => ({ tagName: tag.toUpperCase(), className: '', textContent: '', title: '' }) };

const calls = [];
let answers = {};
global.Omnia = {
    api: { get: async url => { calls.push(url); if (answers[url] instanceof Error) throw answers[url]; return answers[url] === undefined ? null : answers[url]; } },
};
const realDebug = console.debug;
console.debug = () => {};

const badgeSource = read('frontend/js/components/omnia_severity_badge.js');
new Function('window', badgeSource)(windowMock);
new Function('window', badgeSource)(windowMock); // loaded twice: defined once
new Function('window', read('frontend/js/views/biomed_vulns.js'))(windowMock);

// --- the badge ---------------------------------------------------------------------------------
const Badge = registry.get('omnia-severity-badge');
assert(Badge, 'the element is defined');
const badge = new Badge();
badge.setAttribute('level', 'HIGH');
assert.strictEqual(badge.children.length, 0, 'nothing rendered before it is connected');
badge.isConnected = true;
badge.connectedCallback();
assert.strictEqual(badge.dataset.level, 'high');
assert.strictEqual(badge.children.length, 1);
assert.strictEqual(badge.children[0].textContent, 'High');
assert.strictEqual(badge.children[0].className, 'omnia-severity-badge-label');
badge.setAttribute('kev', '');
assert.strictEqual(badge.children.length, 2, 'kev adds the mark');
assert.strictEqual(badge.children[1].textContent, EN['vuln.kev']);
assert.strictEqual(badge.children[1].title, EN['vuln.kev_help']);
badge.removeAttribute('kev');
assert.strictEqual(badge.children.length, 1);
badge.setAttribute('level', EVIL);
assert.strictEqual(badge.dataset.level, 'info', 'an unknown level is info');
assert.strictEqual(badge.children[0].textContent, EN['vuln.severity.info']);
for (const level of ['critical', 'medium', 'low', 'info']) {
    badge.setAttribute('level', level);
    assert.strictEqual(badge.dataset.level, level);
    assert.notStrictEqual(badge.children[0].textContent, `vuln.severity.${level}`, `${level} has a text`);
}
assert(!/innerHTML|style\s*=|shadow/i.test(badgeSource.replace(/^\s*\/\/.*$/gm, '')), 'no HTML injection, no inline style, no Shadow DOM');
const badgeCss = read('frontend/css/omnia_severity_badge.css');
for (const level of ['critical', 'high', 'medium', 'low', 'info']) assert(badgeCss.includes(`[data-level="${level}"]`), `CSS for ${level}`);
assert(read('frontend/index.html').includes('css/omnia_severity_badge.css'), 'the badge CSS is linked');
const appJs = read('frontend/app.js');
assert(appJs.indexOf('js/components/omnia_severity_badge.js') >= 0 && appJs.indexOf('js/views/biomed_vulns.js') > appJs.indexOf('js/components/omnia_severity_badge.js'), 'loaded, badge first');

// --- the vulnerabilities section ----------------------------------------------------------------
const FULL = {
    identified: true,
    missing: ['version', 'comm_version', EVIL],
    lists_downloaded: true,
    checked_at: 1,
    items: [
        { cve_id: 'CVE-2099-1001', part: 'device', severity: 'CRITICAL', cvss: 9.8, kev: true, fixed: '2.0', probable: false, product: 'bbraun infusomat_space_firmware', version: '1.5', found_at: 1 },
        { cve_id: EVIL, part: 'comm', severity: EVIL, cvss: EVIL, kev: false, fixed: EVIL, probable: false, product: EVIL, version: EVIL, found_at: 1 },
        { cve_id: 'CVE-2099-1002', part: EVIL, severity: 'HIGH', cvss: null, kev: false, fixed: '', probable: true, product: 'x', version: '', found_at: 1 },
    ],
};

async function render(id, answer) {
    answers = { [`/api/biomed/assets/${id}/vulns`]: answer };
    calls.length = 0;
    const container = { innerHTML: '' };
    await Omnia.biomed.vulns.render(container, id);
    return container.innerHTML;
}

(async () => {
    assert.strictEqual(typeof Omnia.biomed.vulns.render, 'function');
    const html = await render(5, FULL);
    assert.deepStrictEqual(calls, ['/api/biomed/assets/5/vulns']);
    assert(!html.includes('<img'), 'every value escaped');
    assert(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'shown as text');
    assert(!/style\s*=/.test(html), 'no inline style');
    assert(!/type="password"/.test(html));
    // the NVD link only for a CVE id, escaped
    assert(html.includes('href="https://nvd.nist.gov/vuln/detail/CVE-2099-1001"'));
    assert.strictEqual((html.match(/href="https:\/\/nvd\.nist\.gov/g) || []).length, 2, 'two links: no link for the bad id');
    assert(html.includes('target="_blank" rel="noopener noreferrer"'));
    // the badge: KEV on the first row, the level checked, the bad severity is info
    assert(html.includes('<omnia-severity-badge level="critical" kev>'));
    assert(html.includes('<omnia-severity-badge level="info">'));
    assert(html.includes('<omnia-severity-badge level="high">'));
    assert(html.indexOf('CVE-2099-1001') < html.indexOf('CVE-2099-1002'), 'server order (KEV first) kept');
    assert(html.includes('vuln-row-kev'));
    assert(html.includes('9.8'));
    // parts, probable, fixed version
    assert(html.includes(EN['biomed_vulns.part.device']) && html.includes(EN['biomed_vulns.part.comm']));
    assert(html.includes(EN['biomed_vulns.probable']), 'a finding without a version is probable');
    assert(html.includes(EN['biomed_vulns.check_version']), 'the check-the-version advice');
    assert(html.includes('<code>2.0</code>'), 'the fixed version');
    assert(html.includes(EN['vuln.fixed_unknown']));
    // the missing fields, named (unknown codes dropped)
    const missing = EN['biomed_vulns.missing_fields'].split('{fields}')[0];
    assert(html.includes(missing));
    assert(html.includes(`${EN['biomed_vulns.missing.version']}, ${EN['biomed_vulns.missing.comm_version']}`));

    // empty answers explain why
    assert((await render(6, { identified: true, missing: [], items: [], lists_downloaded: true })).includes(EN['biomed_vulns.none_found']));
    assert((await render(7, { identified: false, missing: ['vendor'], items: [], lists_downloaded: true })).includes(EN['biomed_vulns.not_identified']));
    const noLists = await render(8, { identified: false, missing: [], items: [], lists_downloaded: false });
    assert(noLists.includes(EN['biomed_vulns.no_lists']));
    assert(!noLists.includes(EN['biomed_vulns.check_version']), 'no advice without probable findings');

    // a product not saved yet: no request
    const unsaved = await render('abc', FULL);
    assert.deepStrictEqual(calls, []);
    assert(unsaved.includes(EN['biomed_vulns.save_first']));
    // a failed load
    const failed = await render(9, new Error('boom'));
    assert(failed.includes(EN['vuln.load_error']) && failed.includes('role="alert"'));

    // an older answer never overwrites a newer one
    const container = { innerHTML: '' };
    let release;
    answers = { '/api/biomed/assets/10/vulns': FULL, '/api/biomed/assets/11/vulns': { identified: true, missing: [], items: [], lists_downloaded: true } };
    const slowGet = Omnia.api.get;
    Omnia.api.get = url => (url.endsWith('/10/vulns') ? new Promise(r => { release = () => r(FULL); }) : slowGet(url));
    const first = Omnia.biomed.vulns.render(container, 10);
    await Omnia.biomed.vulns.render(container, 11);
    release();
    await first;
    Omnia.api.get = slowGet;
    assert(container.innerHTML.includes(EN['biomed_vulns.none_found']), 'the newer product stays shown');

    // texts: every key of the module and the server messages in all 5 languages, same placeholders
    const source = read('frontend/js/views/biomed_vulns.js');
    const keys = new Set([...source.matchAll(/'((?:biomed_vulns|vuln)\.[a-z_.]+)'/g)].map(m => m[1]));
    keys.add('vuln.severity.info').add('vuln.kind.biomed').add('threat_title_medical_device_vulnerability');
    for (const code of ['biomed.notice.vulnerability', 'biomed.part.device', 'biomed.part.comm']) keys.add(`server_msg.${code}`);
    for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
        const locale = loadLocale(lang);
        for (const key of keys) {
            assert(typeof locale[key] === 'string' && locale[key].length > 0, `${lang}: ${key}`);
            const placeholders = s => [...s.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',');
            assert.strictEqual(placeholders(locale[key]), placeholders(EN[key]), `${lang}: ${key} placeholders`);
        }
    }
    assert(/\{product\}.*\{cve\}.*\{part\}/.test(EN['server_msg.biomed.notice.vulnerability']));

    console.debug = realDebug;
    console.log('OK: biomedical vulnerabilities UI and <omnia-severity-badge>');
})().catch(e => {
    console.debug = realDebug;
    console.error(e);
    process.exit(1);
});
