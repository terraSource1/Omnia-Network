// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20f: the user cannot miss that new vulnerabilities are not checked or not e-mailed
// (frontend/js/components/vuln_setup_notice.js). With a small DOM and a mocked GET /api/vuln/status:
// downloads off gives one line with a button to the Admin card, no e-mail report recipient one line
// with a button to the e-mail settings; both set up gives none; other users read "ask an Admin" and
// get no button; texts go in as text; the Vulnerabilities page and the Threat centre mount it; the
// notification centre opens a vulnerability notice on its device (`#vuln/<kind>/<id>`, `ssh` too)
// and offers no isolation for it; every text in 5 languages with the same placeholders.
//
//   node backend/tests/test_vuln_setup_notice_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/components/vuln_setup_notice.js');
const EVIL = '<img src=x onerror=alert(1)>';

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LANGS = ['en', 'it', 'de', 'fr', 'es'];
const EN = loadLocale('en');
let hostile = false;
const fill = (text, params) => Object.entries(params || {}).reduce((out, [k, v]) => out.replace(`{${k}}`, v), text);
const t = (key, params) => (hostile ? `${EVIL}${key}` : fill(key in EN ? EN[key] : key, params));

// ------------------------------------------------------------------ a small DOM

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.className = '';
        this.textContent = '';
        this.parentNode = null;
        this.type = '';
    }
    get isConnected() {
        let node = this;
        while (node.parentNode) node = node.parentNode;
        return node === body;
    }
    set innerHTML(value) { throw new Error(`innerHTML used with ${value}`); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
    append(...els) { els.forEach(e => { e.parentNode = this; this.children.push(e); }); }
    remove() {
        if (!this.parentNode) return;
        const list = this.parentNode.children;
        list.splice(list.indexOf(this), 1);
        this.parentNode = null;
    }
    has(cls) { return this.className.split(/\s+/).includes(cls); }
    walk(out = []) { this.children.forEach(c => { out.push(c); c.walk(out); }); return out; }
    querySelectorAll(selector) {
        const scoped = selector.match(/^:scope > \.([\w-]+)$/);
        assert(scoped, `selector ${selector} not mocked`);
        return this.children.filter(c => c.has(scoped[1]));
    }
    text() { return [this.textContent, ...this.children.map(c => c.text())].filter(Boolean).join(' '); }
}

const body = new El('body');
const document = { createElement: tag => new El(tag), getElementById: () => null };

let admin = true;
let status = null;
const urls = [];
const window = { canDo: level => (level === 'admin' ? admin : true), t: (key, params) => t(key, params) };
const Omnia = {
    api: {
        get: async (url, opts) => {
            urls.push([url, opts]);
            return status;
        }
    }
};
new Function('window', 'document', 'Omnia', SOURCE)(window, document, Omnia);

function slot() {
    const container = new El('div');
    body.append(container);
    return container;
}
const lines = container => container.querySelectorAll(':scope > .vuln-setup-notice');
const buttons = el => el.walk().filter(c => c.tagName === 'BUTTON').map(b => [b.getAttribute('data-on-click'), b.textContent]);

const OFF = { env_enabled: true, enabled: false, warnings: { email_ready: false, advice_mode: 'immediate' } };
const READY = { env_enabled: true, enabled: true, warnings: { email_ready: true, advice_mode: 'immediate' } };

(async () => {
    // ------------------------------------------------------------------ source rules
    assert(!/innerHTML/.test(SOURCE), 'the notice is built with textContent only');
    assert(!/type=["']password/.test(SOURCE));

    // ------------------------------------------------------------------ an Admin, nothing set up
    const page = slot();
    Omnia.vulnSetup.mount(page, OFF);
    Omnia.vulnSetup.mount(page, OFF);
    const [downloads, email, ...more] = lines(page);
    assert(downloads && email && !more.length, 'two lines, mounted twice');
    assert.strictEqual(downloads.getAttribute('role'), 'status');
    assert(downloads.text().includes(EN['vuln.setup.downloads_off_title']) && downloads.text().includes(EN['vuln.setup.downloads_off_desc']));
    assert.deepStrictEqual(buttons(downloads), [['Omnia.vulnSetup.openDownloads', EN['vuln.setup.open_downloads']]]);
    assert(email.text().includes(EN['vuln.setup.email_off_title']) && email.text().includes(EN['vuln.setup.email_off_desc']));
    assert.deepStrictEqual(buttons(email), [['openEmailAlertSettings', EN['vuln.setup.open_email']]]);
    assert(!downloads.text().includes(EN['vuln.setup.ask_admin']));
    assert.strictEqual(typeof Omnia.vulnSetup.openDownloads, 'function', 'the button handler resolves');

    // ------------------------------------------------------------------ one at a time, then none
    Omnia.vulnSetup.mount(page, { ...READY, enabled: false });
    assert.deepStrictEqual(lines(page).map(buttons), [[['Omnia.vulnSetup.openDownloads', EN['vuln.setup.open_downloads']]]]);
    Omnia.vulnSetup.mount(page, { ...READY, warnings: { email_ready: false } });
    assert.deepStrictEqual(lines(page).map(buttons), [[['openEmailAlertSettings', EN['vuln.setup.open_email']]]]);
    Omnia.vulnSetup.mount(page, READY);
    assert.strictEqual(lines(page).length, 0, 'everything set up: no line');
    // switched off on the server (OMNIA_VULN=off): the page's own banner says so, no Admin button
    Omnia.vulnSetup.mount(page, { ...READY, env_enabled: false, enabled: false });
    assert.strictEqual(lines(page).length, 0);
    Omnia.vulnSetup.mount(page, null);
    assert.strictEqual(lines(page).length, 0, 'no status: nothing');

    // ------------------------------------------------------------------ other users: told, no button
    admin = false;
    Omnia.vulnSetup.mount(page, OFF);
    assert.strictEqual(lines(page).length, 2);
    lines(page).forEach(line => {
        assert.deepStrictEqual(buttons(line), []);
        assert(line.text().includes(EN['vuln.setup.ask_admin']));
    });
    admin = true;

    // ------------------------------------------------------------------ the Threat centre reads the status
    status = OFF;
    const centre = slot();
    await Omnia.vulnSetup.mountFetched(centre);
    assert.deepStrictEqual(urls.pop(), ['/api/vuln/status', { orNull: true }]);
    assert.strictEqual(lines(centre).length, 2);
    status = null; // no network area: the API answers 403, orNull gives null
    await Omnia.vulnSetup.mountFetched(centre);
    assert.strictEqual(lines(centre).length, 0);

    // ------------------------------------------------------------------ texts are text, even hostile ones
    hostile = true;
    const hostileSlot = slot();
    Omnia.vulnSetup.mount(hostileSlot, OFF);
    assert(lines(hostileSlot)[0].text().includes(EVIL), 'kept as text');
    assert(!hostileSlot.walk().some(el => el.tagName === 'IMG'));
    hostile = false;

    // ------------------------------------------------------------------ session 4c: downloads on, no CVE list
    // The Threat centre downloads the KEV catalogue on its own; with no NVD / OSV list nothing is
    // checked, so the page must not read "0 vulnerabilities".
    const NO_CVE = { ...READY, cve_lists_downloaded: false, cve_list_error: null, totals: { vulnerabilities: 0, kev: 1781 } };
    const cvePage = slot();
    Omnia.vulnSetup.mount(cvePage, NO_CVE);
    const [noCve, ...others] = lines(cvePage);
    assert(noCve && !others.length, 'one line');
    assert(noCve.text().includes(EN['vuln.setup.no_cve_title']) && noCve.text().includes(EN['vuln.setup.no_cve_desc']));
    assert.deepStrictEqual(buttons(noCve), [['Omnia.vulnSetup.downloadNow', EN['vuln.setup.download_now']]]);
    // the last error is told, as text
    Omnia.vulnSetup.mount(cvePage, { ...NO_CVE, cve_list_error: `HTTP 503 ${EVIL}` });
    const failed = lines(cvePage)[0];
    assert(failed.text().includes(EN['vuln.setup.no_cve_failed'].replace('{error}', `HTTP 503 ${EVIL}`)), failed.text());
    assert(!cvePage.walk().some(el => el.tagName === 'IMG'));
    // a list stored, an update running, or the downloads off: not this line
    for (const s of [{ ...NO_CVE, cve_lists_downloaded: true }, { ...NO_CVE, running: true }, { ...NO_CVE, enabled: false }, { ...NO_CVE, env_enabled: false }, READY]) {
        Omnia.vulnSetup.mount(cvePage, s);
        assert(!lines(cvePage).some(l => l.text().includes(EN['vuln.setup.no_cve_title'])), JSON.stringify(s));
    }
    // other users: told to ask an Admin, no button
    admin = false;
    Omnia.vulnSetup.mount(cvePage, NO_CVE);
    assert.deepStrictEqual(buttons(lines(cvePage)[0]), []);
    assert(lines(cvePage)[0].text().includes(EN['vuln.setup.ask_admin']));
    admin = true;
    // the button starts the downloads (POST /api/vuln/refresh) and says so
    const posts = [];
    const toasts = [];
    Omnia.api.post = async (url, body) => { posts.push([url, body]); return { status: 'started' }; };
    window.showToast = (message, type) => toasts.push([message, type]);
    await Omnia.vulnSetup.downloadNow();
    assert.deepStrictEqual(posts, [['/api/vuln/refresh', {}]]);
    assert.deepStrictEqual(toasts.pop(), [EN['vuln.settings.refresh_started'], 'info']);
    Omnia.api.post = async () => { throw Object.assign(new Error('refused'), { status: 409 }); };
    await Omnia.vulnSetup.downloadNow();
    assert.deepStrictEqual(toasts.pop(), [EN['vuln.settings.refresh_error'], 'error']);
    admin = false;
    await Omnia.vulnSetup.downloadNow();
    assert.strictEqual(toasts.length, 0, 'not an Admin: nothing sent');
    admin = true;

    // the page itself: no "0 vulnerabilities" and no 0 per device while no CVE list is stored
    const viewHost = { currentLang: 'en', canDo: () => true }; // the page is Admin only (2026-11-18)
    const root = { html: '', set innerHTML(v) { this.html = v; }, get innerHTML() { return this.html; }, querySelector: () => null };
    const answers = { '/api/vuln/status': NO_CVE, '/api/vuln/assets': { lists_downloaded: false, assets: [{ kind: 'agent', id: 3, name: 'debian-13', items: 900, not_identified: 0, findings: 0, kev: 0, critical: 0, security_updates: 0, checked_at: 0 }] } };
    const ViewOmnia = { api: { get: async url => answers[url] } };
    const escapeHTML = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    const tp = (key, params) => fill(key in EN ? EN[key] : key, params);
    new Function('window', 'Omnia', 'escapeHTML', 't', read('frontend/js/views/vuln_view.js'))(viewHost, ViewOmnia, escapeHTML, tp);
    await viewHost.renderVulnView(root);
    assert(root.html.includes(escapeHTML(tp('vuln.totals_no_cve', { kev: 1781 }))), 'the totals line says no device was checked');
    assert(!root.html.includes(escapeHTML(tp('vuln.totals', { vulnerabilities: 0, kev: 1781 }))), 'never "0 vulnerabilities"');
    assert(!root.html.includes(escapeHTML(EN['vuln.banner.no_lists'])), 'the notice says it once');
    assert(root.html.includes(`title="${escapeHTML(EN['vuln.not_checked'])}"`), 'a device reads "not checked", not 0');
    // once a CVE list is stored: the usual totals and counts
    answers['/api/vuln/status'] = { ...NO_CVE, cve_lists_downloaded: true, totals: { vulnerabilities: 120000, kev: 1781 } };
    answers['/api/vuln/assets'] = { ...answers['/api/vuln/assets'], lists_downloaded: true };
    await ViewOmnia.vuln.reload();
    assert(root.html.includes(escapeHTML(tp('vuln.totals', { vulnerabilities: 120000, kev: 1781 }))));
    assert(!root.html.includes(EN['vuln.not_checked']));
    assert(!root.html.includes(EN['vuln.none_identified']));
    // lists stored, but no program of the device recognised (Ubuntu packages, vps-example): not "0"
    answers['/api/vuln/assets'] = { lists_downloaded: true, assets: [{ kind: 'agent', id: 20, name: 'vps-example', items: 726, not_identified: 726, findings: 0, kev: 0, critical: 0, security_updates: 0, checked_at: 0 }] };
    await ViewOmnia.vuln.reload();
    assert(root.html.includes(`title="${escapeHTML(EN['vuln.none_identified'])}"`), 'nothing recognised reads "not checked", not 0');

    // ------------------------------------------------------------------ where it is mounted
    const vulnView = read('frontend/js/views/vuln_view.js');
    assert(vulnView.includes('<div id="vuln-setup-slot"></div>') && vulnView.includes("Omnia.vulnSetup.mount(state.root.querySelector('#vuln-setup-slot'), state.status)"));
    assert(!vulnView.includes('vuln.banner.disabled'), 'the old banner without a button is gone');
    const threatCentre = read('frontend/js/views/threat_news_view.js');
    assert(threatCentre.includes('<div id="tn-vuln-setup-slot"></div>') && threatCentre.includes("Omnia.vulnSetup.mountFetched(state.root.querySelector('#tn-vuln-setup-slot'))"));
    const app = read('frontend/app.js');
    const at = file => app.indexOf(`'${file}'`);
    assert(at('js/components/vuln_setup_notice.js') > 0 && at('js/components/vuln_setup_notice.js') < at('js/views/vuln_view.js') && at('js/views/vuln_view.js') < at('js/views/threat_news_view.js'));

    // ------------------------------------------------------------------ the notification centre
    const bell = read('frontend/js/navigation_notifications.js');
    assert(bell.includes("const VULN_NOTICE_TYPES = ['DEVICE_VULNERABILITY', 'DEVICE_VULNERABILITY_SUMMARY'];"));
    assert(bell.includes("${isVulnNotice ? '' : `<button type=\"button\" class=\"btn btn-sm\" data-on-click=\"whitelistAdminRootDevice\""), 'no root exception for a notice');
    assert(bell.includes("${isVulnNotice ? '' : !isIsolated ? `"), 'no isolation for a notice');
    assert(bell.includes('Omnia.deepLink.parse(String(params.link') && bell.includes('data-on-click="Omnia.nav.openVulnNotice"'));
    const host = { location: { hash: '' }, addEventListener() {}, history: {} };
    const LinkOmnia = {};
    new Function('window', 'sessionStorage', 'Omnia', read('frontend/js/deep_link.js'))(host, { setItem() {}, getItem() { return null; }, removeItem() {} }, LinkOmnia);
    for (const kind of ['agent', 'snmp', 'ssh']) assert.deepStrictEqual(LinkOmnia.deepLink.parse(`#vuln/${kind}/7`), { kind, id: 7 }, kind);
    for (const bad of ['#vuln/ssh/0', '#vuln/ssh/7"><img>', 'javascript:alert(1)', '#vuln/shell/7']) assert.strictEqual(LinkOmnia.deepLink.parse(bad), null, bad);

    // ------------------------------------------------------------------ 5 languages, same placeholders
    const KEYS = ['vuln.setup.downloads_off_title', 'vuln.setup.downloads_off_desc', 'vuln.setup.open_downloads', 'vuln.setup.email_off_title',
        'vuln.setup.email_off_desc', 'vuln.setup.open_email', 'vuln.setup.ask_admin', 'notif_open_vuln', 'threat_title_device_vulnerability',
        'threat_title_device_vulnerability_summary', 'server_msg.vuln.notice.finding', 'server_msg.vuln.notice.finding_kev',
        'server_msg.vuln.notice.summary', 'server_msg.vuln.notice.to_check', 'vuln.setup.no_cve_title', 'vuln.setup.no_cve_desc',
        'vuln.setup.no_cve_failed', 'vuln.setup.download_now', 'vuln.totals_no_cve', 'vuln.not_checked'];
    const holes = text => (text.match(/\{\w+\}/g) || []).sort().join(',');
    for (const lang of LANGS) {
        const L = loadLocale(lang);
        for (const key of KEYS) {
            assert(typeof L[key] === 'string' && L[key].trim(), `${lang}: ${key}`);
            assert.strictEqual(holes(L[key]), holes(EN[key]), `${lang}: ${key} placeholders`);
        }
        assert(!('vuln.banner.disabled' in L), `${lang}: unused key removed`);
    }
    assert.strictEqual(holes(EN['server_msg.vuln.notice.summary']), '{devices},{exploited},{findings},{to_check}');
    assert.strictEqual(holes(EN['server_msg.vuln.notice.finding']), '{asset},{cve}');

    console.log('test_vuln_setup_notice_ui: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
