// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-lic, "Licence and responsibility" in About Omnia (about_omnia.js), API mocked:
// - the panel says who may change the licence (the holder from the server's copyright line), the
//   no-warranty / no-liability clause in the warning style, "keep backups", the trademarks file;
// - who confirmed the lawful use of scans (name and date only) and the program's SHA-256, only
//   when it is 64 hex characters; every server value escaped;
// - read-only: no field, button, form or editable area inside the panel;
// - the Terms of Use land as textContent, never as HTML;
// - the Settings card of the source link says only the administrator changes it, audited.
//
//   node backend/tests/test_about_licence_panel_ui.js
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

const elements = {};
const el = id => (elements[id] = elements[id] || { id, innerHTML: '', textContent: '', style: {} });
const answers = {};
const calls = [];
const windowMock = {};
global.window = windowMock;
global.document = { getElementById: el };
global.Omnia = {
    api: {
        get: async url => { calls.push(url); return answers[url] === undefined ? null : answers[url]; },
        raw: async url => { calls.push(url); return answers[url]; },
    },
};
windowMock.Omnia = global.Omnia;
new Function('window', read('frontend/js/views/about_omnia.js'))(windowMock);

const EVIL = '<img src=x onerror=alert(1)>';
const HASH = 'a'.repeat(40) + '0123456789abcdef01234567';
const COPYRIGHT = 'Copyright (C) 2026 Example Holder (Example Org)';
const panelOf = html => {
    const start = html.indexOf('<section class="about-licence-panel"');
    assert(start >= 0, 'the panel is on the page');
    return html.slice(start, html.indexOf('</section>', start) + '</section>'.length);
};

(async () => {
    // ---- the facts, escaped -----------------------------------------------------------------------
    const scan = { accepted: true, by: `admin ${EVIL}`, at: '2026-11-10T09:30:00Z', how: 'dialog' };
    const html = Omnia.about.aboutHtml({ license: 'AGPL-3.0-only', copyright: COPYRIGHT, program_sha256: HASH }, { version: '1.0' }, scan);
    const panel = panelOf(html);
    assert(panel.includes(escapeHTML(t('about.licence_panel.title'))));
    assert(panel.includes(escapeHTML(t('about.licence_panel.licence'))), 'AGPL-3.0-only, no licence key');
    assert(panel.includes(escapeHTML(t('about.licence_panel.who_changes', { holder: 'Example Holder (Example Org)' }))), 'the holder comes from the copyright line');
    assert(panel.includes(escapeHTML(t('about.licence_panel.trademarks'))));
    assert(/class="about-licence-warning" data-testid="about-no-liability">[^<]*sections 15 and 16/.test(panel), 'no liability, in the warning style');
    assert(panel.includes(escapeHTML(t('about.licence_panel.risk'))));
    assert(panel.indexOf('about-no-liability') < panel.indexOf('about-who-changes'), 'the no-liability clause comes first');
    assert(panel.includes(`data-testid="about-program-hash">${HASH}<`));
    assert(panel.includes(escapeHTML(t('about.licence_panel.hash_note'))));
    const date = new Date(scan.at).toLocaleDateString();
    assert(panel.includes(escapeHTML(t('about.licence_panel.scan_terms_by', { name: scan.by, date }))));
    assert(!panel.includes(EVIL), 'the confirming user is escaped');
    assert(!panel.includes('dialog'), 'only name and date of the confirmation');
    assert(panel.includes('id="about-text-terms"'));

    // ---- read-only --------------------------------------------------------------------------------
    for (const control of ['<input', '<textarea', '<select', '<form', '<button', 'contenteditable', 'data-on-']) {
        assert(!panel.includes(control), `no edit control in the panel: ${control}`);
    }

    // ---- what the server may get wrong ------------------------------------------------------------
    for (const bad of [EVIL, HASH.toUpperCase(), HASH + '0', '', null]) {
        const p = panelOf(Omnia.about.aboutHtml({ copyright: COPYRIGHT, program_sha256: bad }, null, null));
        assert(p.includes(`data-testid="about-program-hash">${escapeHTML(t('about.licence_panel.hash_unavailable'))}<`), String(bad));
        assert(!p.includes(EVIL));
    }
    const odd = panelOf(Omnia.about.aboutHtml({ copyright: EVIL }, null, { accepted: false }));
    assert(!odd.includes(EVIL) && odd.includes(escapeHTML(EVIL)), 'an unexpected copyright line is escaped');
    assert(odd.includes(escapeHTML(t('about.licence_panel.scan_terms_none'))));
    assert(panelOf(Omnia.about.aboutHtml(null, null, { accepted: true, how: 'test_run' })).includes(escapeHTML(t('about.licence_panel.scan_terms_yes'))));
    assert(panelOf(Omnia.about.aboutHtml(null, null, { accepted: true, by: 'x', at: 'not a date' })).includes(escapeHTML(t('about.licence_panel.scan_terms_yes'))));
    assert(panelOf(Omnia.about.aboutHtml(null, null, null)).includes('—'), 'no answer: a dash, not an invented holder');

    // ---- the modal: terms as plain text, scan terms read ------------------------------------------
    answers['/api/system/about'] = { copyright: COPYRIGHT, program_sha256: HASH };
    answers['/api/system/scan-terms'] = scan;
    answers['/api/system/about/terms'] = { ok: true, text: async () => `# Terms of use ${EVIL}` };
    answers['/api/system/about/license'] = { ok: true, text: async () => 'L' };
    answers['/api/system/about/notices'] = { ok: true, text: async () => 'N' };
    el('modal-overlay');
    await Omnia.about.openModal();
    assert.strictEqual(el('about-text-terms').textContent, `# Terms of use ${EVIL}`, 'terms as text');
    assert.strictEqual(el('about-text-terms').innerHTML, '', 'never as HTML');
    assert(calls.includes('/api/system/scan-terms') && calls.includes('/api/system/about/terms'));
    assert(el('modal-content-area').innerHTML.includes(HASH));

    // ---- Settings card ----------------------------------------------------------------------------
    assert(Omnia.settings.renderSourceUrlCard().includes(escapeHTML(t('about.licence_panel.settings_admin_only'))));

    // ---- texts ------------------------------------------------------------------------------------
    const keys = Object.keys(EN).filter(k => k.startsWith('about.licence_panel.'));
    assert.strictEqual(keys.length, 14);
    for (const lang of Object.keys(LOCALES)) {
        for (const key of keys) assert(LOCALES[lang][key], `${lang} ${key}`);
        assert(LOCALES[lang]['about.licence_panel.who_changes'].includes('{holder}'), lang);
        assert(/15/.test(LOCALES[lang]['about.licence_panel.no_liability']) && /16/.test(LOCALES[lang]['about.licence_panel.no_liability']), lang);
    }
    console.log('about licence panel UI: ok');
})().catch(e => { console.error(e); process.exit(1); });
