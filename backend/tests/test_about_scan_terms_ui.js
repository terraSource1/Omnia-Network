// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a part A, licence and lawful use of scans, UI with the API mocked:
// - "About Omnia" (about_omnia.js): version, licence, copyright escaped; no source link -> the
//   "operator provides it on request" text; an http(s) link -> "Source code" link; any other
//   scheme is never a link; the licence and notices land as textContent, never as HTML.
// - The Settings → System field: refuses a bad link before the request, sends {source_url},
//   locks itself when the server says OMNIA_SOURCE_URL is set.
// - The lawful-use dialog (scan_terms.js): the sentence, cancel sends nothing, confirm posts the
//   acceptance; refusals arriving together share one dialog.
// - The API client (api_client.js): 409 scan_terms_not_accepted opens the dialog and sends the
//   scan again only once it is confirmed.
//
//   node backend/tests/test_about_scan_terms_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
global.t = (key, params = {}) => {
    assert(key in EN, `missing locale key ${key}`);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

// ---- mocks ----
const calls = [];
const answers = {};
const toasts = [];
const dialogs = [];
let dialogAnswer = true;
const elements = {};
function el(id) {
    if (!elements[id]) {
        elements[id] = {
            id, innerHTML: '', value: '', textContent: '', hidden: true, disabled: false, style: {},
            classList: { set: new Set(), toggle(name, on) { if (on) this.set.add(name); else this.set.delete(name); } },
            focus() {},
        };
    }
    return elements[id];
}
function answer(method, url) {
    const found = answers[`${method} ${url}`];
    if (found instanceof Error) throw found;
    return found;
}
const windowMock = {
    canDo: () => true,
    showToast: (text, kind) => toasts.push([text, kind]),
    showConfirmDialog: async opts => { dialogs.push(opts); await new Promise(r => setTimeout(r, 5)); return dialogAnswer; },
};
global.window = windowMock;
global.document = { getElementById: el };
global.Omnia = {
    api: {
        get: async (url, opts) => { calls.push(['GET', url, undefined, opts]); return answer('GET', url); },
        post: async (url, body, opts) => { calls.push(['POST', url, body, opts]); return answer('POST', url); },
        put: async (url, body, opts) => { calls.push(['PUT', url, body, opts]); return answer('PUT', url); },
        raw: async url => { calls.push(['RAW', url]); return answer('RAW', url); },
    },
};
windowMock.Omnia = global.Omnia;

new Function('window', read('frontend/js/views/about_omnia.js'))(windowMock);
new Function('window', read('frontend/js/scan_terms.js'))(windowMock);

const EVIL = '<img src=x onerror=alert(1)>';

function reset() {
    calls.length = 0;
    toasts.length = 0;
    dialogs.length = 0;
    dialogAnswer = true;
    for (const key of Object.keys(answers)) delete answers[key];
    for (const key of Object.keys(elements)) delete elements[key];
}

function textResponse(text, ok = true) {
    return { ok, text: async () => text };
}

async function aboutPage() {
    const html = Omnia.about.aboutHtml(
        { license: 'AGPL-3.0-only', license_name: EVIL, copyright: EVIL, source_url: '' },
        { version: EVIL },
    );
    assert(!html.includes(EVIL), 'server values are escaped');
    assert(html.includes(escapeHTML(EVIL)));
    assert(html.includes(escapeHTML(t('about.source_none'))), 'no link: the operator provides the source on request');
    assert(!html.includes('<a '), 'no link without a source URL');
    assert(html.includes(escapeHTML(t('about.no_warranty'))));

    const linked = Omnia.about.aboutHtml({ source_url: 'https://example.org/omnia?a=1&b=2' }, { version: '0.1.0' });
    assert(linked.includes('href="https://example.org/omnia?a=1&amp;b=2"'), linked);
    assert(linked.includes('rel="noopener noreferrer"'));
    assert(linked.includes(`>${escapeHTML(t('about.source'))}</a>`), 'the link reads "Source code"');
    assert(!linked.includes(escapeHTML(t('about.source_none'))));

    for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'https://x/"><b>', ' ']) {
        const html2 = Omnia.about.aboutHtml({ source_url: bad }, null);
        assert(!html2.includes('<a '), `never a link: ${bad}`);
        assert(html2.includes(escapeHTML(t('about.source_none'))));
    }
    assert(!/type="password"/.test(read('frontend/js/views/about_omnia.js')));
}

async function openModalFillsTextsAsText() {
    reset();
    answers['GET /api/system/about'] = { license: 'AGPL-3.0-only', license_name: 'GNU AGPL', copyright: 'C', source_url: '' };
    answers['GET /api/system/version'] = { version: '9.9.9' };
    answers['RAW /api/system/about/license'] = textResponse(`LICENSE ${EVIL}`);
    answers['RAW /api/system/about/notices'] = textResponse('', false);
    el('modal-overlay');
    await Omnia.about.openModal();
    assert.strictEqual(el('modal-overlay').style.display, 'flex');
    assert(el('modal-content-area').innerHTML.includes('9.9.9'));
    assert.strictEqual(el('about-text-license').textContent, `LICENSE ${EVIL}`, 'licence as plain text');
    assert.strictEqual(el('about-text-notices').textContent, t('about.load_error'));
    assert.deepStrictEqual(calls.map(c => c[1]).sort(), ['/api/system/about', '/api/system/about/license', '/api/system/about/notices', '/api/system/about/terms', '/api/system/scan-terms', '/api/system/version']);
}

async function sourceUrlField() {
    reset();
    const card = Omnia.settings.renderSourceUrlCard();
    assert(card.includes('id="about-source-url-input"') && !card.includes('type="password"'));
    answers['GET /api/system/about'] = { source_url: 'https://example.org/src', source_url_from_env: false };
    await Omnia.about.loadSourceUrl();
    assert.strictEqual(el('about-source-url-input').value, 'https://example.org/src');
    assert.strictEqual(el('about-source-url-input').disabled, false);

    calls.length = 0;
    el('about-source-url-input').value = 'javascript:alert(1)';
    await Omnia.about.saveSourceUrl();
    assert.strictEqual(calls.length, 0, 'a bad link is refused before the request');
    assert.strictEqual(el('about-source-url-note').textContent, t('about.settings.invalid'));

    el('about-source-url-input').value = '  https://git.example.org/omnia  ';
    answers['PUT /api/settings/source-url'] = { ok: true, status: 200, data: { source_url: 'https://git.example.org/omnia' } };
    await Omnia.about.saveSourceUrl();
    assert.deepStrictEqual(calls[0].slice(0, 3), ['PUT', '/api/settings/source-url', { source_url: 'https://git.example.org/omnia' }]);
    assert.strictEqual(el('about-source-url-note').textContent, t('about.settings.saved'));

    el('about-source-url-input').value = '';
    answers['PUT /api/settings/source-url'] = { ok: false, status: 409, data: { detail: 'source_url_set_by_environment' } };
    await Omnia.about.saveSourceUrl();
    assert.strictEqual(el('about-source-url-input').disabled, true);
    assert.strictEqual(el('about-source-url-note').textContent, t('about.settings.from_env'));

    answers['GET /api/system/about'] = { source_url: 'https://env.example', source_url_from_env: true };
    el('about-source-url-input').disabled = false;
    await Omnia.about.loadSourceUrl();
    assert.strictEqual(el('about-source-url-input').disabled, true, 'OMNIA_SOURCE_URL locks the field');
}

async function scanTermsDialog() {
    reset();
    dialogAnswer = false;
    assert.strictEqual(await Omnia.scanTerms.confirm(), false);
    assert.strictEqual(dialogs.length, 1);
    assert.strictEqual(dialogs[0].message, 'Use Omnia only on networks and devices you are authorised to scan.');
    assert.strictEqual(dialogs[0].title, t('scan_terms.title'));
    assert(!calls.some(c => c[0] === 'POST'), 'cancel records nothing');
    assert.deepStrictEqual(toasts[0], [t('scan_terms.refused'), 'warning']);

    reset();
    answers['POST /api/system/scan-terms/accept'] = { ok: true, status: 200, data: { accepted: true, by: 'admin' } };
    const both = await Promise.all([Omnia.scanTerms.confirm(), Omnia.scanTerms.confirm()]);
    assert.deepStrictEqual(both, [true, true]);
    assert.strictEqual(dialogs.length, 1, 'one dialog for refusals arriving together');
    assert.deepStrictEqual(calls.filter(c => c[0] === 'POST').map(c => c[1]), ['/api/system/scan-terms/accept']);

    reset();
    answers['POST /api/system/scan-terms/accept'] = { ok: false, status: 403, data: { detail: 'Permessi insufficienti per questa operazione.' } };
    assert.strictEqual(await Omnia.scanTerms.confirm(), false);
    assert.deepStrictEqual(toasts[0], [t('scan_terms.accept_failed'), 'error']);

    // the sentence is in every language
    for (const lang of Object.keys(LOCALES)) assert(LOCALES[lang]['scan_terms.sentence'].length > 20, lang);
}

async function apiClientRetries() {
    const sent = [];
    let refuse = true;
    const clientWindow = {
        Omnia: {},
        location: { href: 'http://127.0.0.1:8901/index.html', origin: 'http://127.0.0.1:8901' },
        addEventListener() {},
        fetch: async (input, init) => {
            sent.push([String(input), init && init.body]);
            if (refuse) return new Response(JSON.stringify({ detail: 'scan_terms_not_accepted' }), { status: 409 });
            return new Response(JSON.stringify({ started: true }), { status: 200 });
        },
    };
    new Function('window', read('frontend/js/api_client.js'))(clientWindow);
    let confirmAnswer = false;
    let asked = 0;
    clientWindow.Omnia.scanTerms = { REFUSAL: 'scan_terms_not_accepted', confirm: async () => { asked += 1; refuse = !confirmAnswer; return confirmAnswer; } };

    const declined = await clientWindow.Omnia.api.post('/api/it-assets/scan-network', { mode: 'fast' }, { withStatus: true });
    assert.strictEqual(declined.status, 409);
    assert.strictEqual(asked, 1);
    assert.strictEqual(sent.length, 1, 'declined: the scan is not sent again');

    sent.length = 0;
    refuse = true;
    confirmAnswer = true;
    const accepted = await clientWindow.Omnia.api.post('/api/it-assets/scan-network', { mode: 'fast' });
    assert.deepStrictEqual(accepted, { started: true });
    assert.deepStrictEqual(sent, [['/api/it-assets/scan-network', '{"mode":"fast"}'], ['/api/it-assets/scan-network', '{"mode":"fast"}']]);

    // another 409 is not the dialog's business
    sent.length = 0;
    asked = 0;
    clientWindow.fetch = async () => new Response(JSON.stringify({ detail: 'already_running' }), { status: 409 });
    new Function('window', read('frontend/js/api_client.js'))(clientWindow);
    clientWindow.Omnia.scanTerms = { REFUSAL: 'scan_terms_not_accepted', confirm: async () => { asked += 1; return true; } };
    const other = await clientWindow.Omnia.api.post('/api/it-assets/scan-subnets/run', {}, { withStatus: true });
    assert.strictEqual(other.status, 409);
    assert.strictEqual(asked, 0);
}

function menuAndPages() {
    const html = read('frontend/index.html');
    assert(html.includes('data-args=\'["about"]\''), 'the user menu has About Omnia');
    assert(html.includes('css/legal.css'));
    const app = read('frontend/app.js');
    assert(app.includes("'js/scan_terms.js'") && app.includes("'js/views/about_omnia.js'"));
    assert(read('frontend/js/shell_actions.js').includes("item === 'about'"));
}

(async () => {
    await aboutPage();
    await openModalFillsTextsAsText();
    await sourceUrlField();
    await scanTermsDialog();
    await apiClientRetries();
    menuAndPages();
    console.log('OK: About Omnia, source link field, lawful-use dialog and API client retry');
})().catch(e => { console.error(e); process.exit(1); });
