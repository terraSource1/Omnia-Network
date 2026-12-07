// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Threat center UI (frontend/js/views/threat_news_*.js, session 11): links only https, feed text
// escaped in the list, and "Translate": the browser's Translator API translates in the page with
// nothing leaving the machine; without it an external translator opens only after the confirm
// dialog, in a new tab without opener or referrer.
//
//   node backend/tests/test_threat_news_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

// escapeHTML as the page defines it (frontend/js/core.js)
new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const localeHost = {};
new Function('window', read('frontend/js/locales/en.js'))(localeHost);
const EN = localeHost.omniaLocales.en;
global.t = (key, params = {}) => {
    assert(key in EN, `missing locale key ${key}`);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

const opened = [];
let confirmAnswer = false;
let confirmCalls = 0;
const windowMock = {
    currentLang: 'it',
    open: (...args) => { opened.push(args); return null; },
    showConfirmDialog: async () => { confirmCalls += 1; return confirmAnswer; },
};
global.window = windowMock;
global.self = {};
global.Omnia = { pager: { render: () => '' } };

class FakeEl {
    constructor() { this.children = []; this.hidden = true; this.textContent = ''; this.className = ''; }
    appendChild(child) { this.children.push(child); return child; }
    replaceChildren() { this.children = []; }
}
global.document = { createElement: () => new FakeEl() };

for (const file of ['threat_news_translate.js', 'threat_news_view.js']) {
    new Function('window', read(`frontend/js/views/${file}`))(windowMock);
}
const view = Omnia.threatNews.view;
const translator = Omnia.threatNews.translator;

async function main() {
    console.log('--- TEST 1: only https links survive ---');
    assert.strictEqual(view.safeLink('https://www.cisa.gov/news/a'), 'https://www.cisa.gov/news/a');
    for (const bad of ['javascript:alert(1)', 'http://example.org/', 'data:text/html,x', '//evil.example/', '', null, 42]) {
        assert.strictEqual(view.safeLink(bad), '', `${bad} must be dropped`);
    }
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: badges and severity never carry raw feed text ---');
    assert(!view.severityBadge('"><img src=x onerror=alert(1)>').includes('<img'));
    assert(view.severityBadge('critical').includes('tn-sev-critical'));
    const badges = view.flagBadges({ id: 1, exploited: true });
    assert(badges.includes(EN['threatnews.badge.exploited']));
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 2b: only a CVE match is "touches my devices"; a product-only match is "product present" ---');
    const byCve = view.flagBadges({ id: 2, match: { cve: true, product: true } });
    assert(byCve.includes(EN['threatnews.badge.relevant']) && !byCve.includes(EN['threatnews.badge.product']));
    const byProduct = view.flagBadges({ id: 3, match: { cve: false, product: true } });
    assert(byProduct.includes(EN['threatnews.badge.product']) && !byProduct.includes(EN['threatnews.badge.relevant']));
    const none = view.flagBadges({ id: 4 });
    assert(!none.includes(EN['threatnews.badge.relevant']) && !none.includes(EN['threatnews.badge.product']));
    console.log('✔ Test 2b PASSED');

    const item = { id: 7, title: 'Exploited flaw <b>in</b> router', summary: 'Patch now.', link: 'https://www.cisa.gov/x' };

    console.log('--- TEST 3: Translator API present: translated in the page, nothing opened ---');
    const created = [];
    global.self = {
        Translator: {
            availability: async () => 'available',
            create: async (pair) => { created.push(pair); return { translate: async text => `IT:${text}`, destroy() {} }; },
        },
    };
    const out = new FakeEl();
    await translator.translate(item, out, null);
    assert.deepStrictEqual(created, [{ sourceLanguage: 'en', targetLanguage: 'it' }]);
    assert.strictEqual(opened.length, 0, 'no external tab');
    assert.strictEqual(confirmCalls, 0, 'no confirm dialog');
    assert.strictEqual(out.hidden, false);
    assert(out.children.some(c => c.textContent === 'IT:Exploited flaw <b>in</b> router'), 'text set as textContent');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: no Translator API, user cancels: nothing leaves the machine ---');
    global.self = {};
    confirmAnswer = false;
    await translator.translate(item, new FakeEl(), null);
    assert.strictEqual(confirmCalls, 1);
    assert.strictEqual(opened.length, 0);
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: no Translator API, user confirms: external tab with noopener,noreferrer ---');
    confirmAnswer = true;
    await translator.translate(item, new FakeEl(), null);
    assert.strictEqual(confirmCalls, 2);
    assert.strictEqual(opened.length, 1);
    const [url, target, features] = opened[0];
    assert(url.startsWith('https://translate.google.com/?'), url);
    assert.strictEqual(new URL(url).searchParams.get('tl'), 'it');
    assert.strictEqual(target, '_blank');
    assert.strictEqual(features, 'noopener,noreferrer');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: Translator API without the pair falls back to the confirm dialog ---');
    global.self = { Translator: { availability: async () => 'unavailable', create: async () => { throw new Error('no'); } } };
    confirmAnswer = false;
    await translator.translate(item, new FakeEl(), null);
    assert.strictEqual(confirmCalls, 3);
    assert.strictEqual(opened.length, 1, 'still only the earlier tab');
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: the item language is the source language; same language, nothing to translate ---');
    windowMock.currentLang = 'en';
    assert.strictEqual(translator.targetFor(item), null, 'English item, English UI');
    assert.strictEqual(translator.targetFor({ ...item, language: 'de' }), 'en', 'German item, English UI');
    assert.strictEqual(translator.targetFor({ ...item, language: '<x>' }), null, 'a bad language falls back to English');
    confirmAnswer = true;
    await translator.translate({ ...item, language: 'de' }, new FakeEl(), null);
    const last = new URL(opened[opened.length - 1][0]);
    assert.strictEqual(last.searchParams.get('sl'), 'de');
    assert.strictEqual(last.searchParams.get('tl'), 'en');
    console.log('✔ Test 7 PASSED');
}

main().then(() => console.log('OK: threat center UI checks passed')).catch(err => {
    console.error(err);
    process.exit(1);
});
