// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-net, part C: the file integrity card (frontend/js/views/fim_panel.js) suggests the
// website folder on a Linux agent. Checks: /var/www/ offered by default and editable, only to an
// Admin, only for Linux agents that do not already watch it; nothing saved without the
// confirmation; the folder added to the agent's list with the existing PUT; a bad folder refused
// in the page; the host name escaped.
//
//   node backend/tests/test_fim_web_folder_ui.js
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
global.t = (key, params = {}) => {
    if (!(key in LOCALES.en)) throw new Error('missing key ' + key);
    return LOCALES.en[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
for (const lang of ['it', 'de', 'fr', 'es']) {
    for (const key of Object.keys(LOCALES.en).filter(k => k.startsWith('fim.web_'))) {
        assert.ok(LOCALES[lang][key], `${lang} misses ${key}`);
    }
}

const EVIL = '<img src=x onerror=alert(1)>';
const inputs = {};
const slot = {
    innerHTML: '',
    querySelector(sel) {
        const id = sel.replace('#', '');
        if (!this.innerHTML.includes(`id="${id}"`)) return null;
        if (!(id in inputs)) inputs[id] = { value: /value="([^"]*)"/.exec(this.innerHTML.slice(this.innerHTML.indexOf(`id="${id}"`)))[1] };
        return inputs[id];
    },
};

let admin = true;
let confirmAnswer = false;
let confirms = [];
const puts = [];
const toasts = [];
const AGENTS = [
    { id: 7, hostname: `web${EVIL}`, os: 'linux', revoked: false, last_seen: 1, paths: ['/etc/passwd', '/etc/hosts'], custom: false, baseline_files: 2 },
    { id: 8, hostname: 'pc', os: 'windows', revoked: false, last_seen: 1, paths: ['@services'], custom: false, baseline_files: 0 },
    { id: 9, hostname: 'site', os: 'linux', revoked: false, last_seen: 1, paths: ['/var/'], custom: true, baseline_files: 9 },
];
global.window = global;
global.Omnia = {
    api: {
        get: async () => ({ ok: true, status: 200, data: { agents: AGENTS, max_paths: 64, max_entries: 2000 } }),
        put: async (url, body) => {
            puts.push({ url, body });
            return { ok: true, status: 200, data: {} };
        },
        post: async () => ({ ok: true, status: 200, data: {} }),
    },
};
global.canDo = level => admin && level === 'admin';
global.showToast = (msg, type) => toasts.push([msg, type]);
global.showConfirmDialog = async opts => {
    confirms.push(opts.message);
    return confirmAnswer;
};
new Function('window', read('frontend/js/views/fim_panel.js'))(global);
const fim = Omnia.logs.fim;
const tick = () => new Promise(r => setImmediate(r));

(async () => {
    // the helpers
    assert.strictEqual(fim.webFolder(' /srv/site '), '/srv/site/');
    assert.strictEqual(fim.webFolder('/var/www/'), '/var/www/');
    for (const bad of ['var/www', '/var/../etc/', '/a\nb', '', '/x/./y']) assert.strictEqual(fim.webFolder(bad), null, bad);
    assert.ok(fim.watches(['/var/'], '/var/www/'));
    assert.ok(fim.watches(['/var/www'], '/var/www/'));
    assert.ok(!fim.watches(['/var/www.old/', '/etc/'], '/var/www/'));

    fim.mount(slot);
    await tick();
    const html = slot.innerHTML;
    // offered once: the Linux agent without it; the Windows agent never; agent 9 already watches /var/
    assert.ok(html.includes('id="fim-web-7"') && html.includes('value="/var/www/"'));
    assert.ok(!html.includes('id="fim-web-8"') && !html.includes('id="fim-web-9"'));
    assert.ok(html.includes(escapeHTML(t('fim.web_watched', { path: '/var/www/' }))));
    assert.ok(html.includes(escapeHTML(t('fim.web_help', { max: 2000 }))));
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(`web${EVIL}`)));
    assert.ok(!/type="password"/.test(html));

    // nothing is saved without the confirmation; the message names the folder and the host
    await fim.watchWebFolder(7);
    assert.strictEqual(puts.length, 0);
    assert.strictEqual(confirms.length, 1);
    assert.ok(confirms[0].includes('/var/www/') && confirms[0].includes(`web${EVIL}`));

    // an edited folder, confirmed: added to the agent's list with the same PUT
    inputs['fim-web-7'].value = '/srv/www/shop';
    confirmAnswer = true;
    await fim.watchWebFolder(7);
    assert.deepStrictEqual(puts, [{ url: '/api/logs/fim/agents/7/paths', body: { paths: ['/etc/passwd', '/etc/hosts', '/srv/www/shop/'] } }]);

    // a bad folder is refused in the page, without a request
    await tick();
    inputs['fim-web-7'] = { value: 'www' };
    await fim.watchWebFolder(7);
    assert.strictEqual(puts.length, 1);
    assert.deepStrictEqual(toasts.pop(), [t('fim.web_bad_path'), 'error']);

    // not an Admin: no suggestion, no request
    admin = false;
    fim.mount(slot);
    await tick();
    assert.ok(!slot.innerHTML.includes('fim-web-'));
    await fim.watchWebFolder(7);
    assert.strictEqual(puts.length, 1);
    console.log('fim web folder UI: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
