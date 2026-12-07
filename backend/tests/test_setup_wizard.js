// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a: the first-run wizard of the login page (frontend/js/setup_and_recovery.js) on a tiny
// DOM, with the setup and password-policy APIs mocked. Checks: the "Company" / "Private use" choice
// shows the fields and asks the company name only for a company, the username proposed from the
// names (accents folded, [a-z0-9._-]) until the person edits it, the password rules shown from the
// server's policy, no e-mail field, the fields checked as the server does (fixed codes, texts in
// five languages), what is sent, and the organisation name shown as text on the next screen.
// The first step is the language: the browser's preselected (English when none of the five
// matches), a click switches the page language and the wizard redraws in it, keeping what was typed.
// Session 4j: the kind is two big cards (its own step), the installation code is asked only when the
// server says so (another computer), and the setup ends on the two-step verification step: the QR
// of POST /api/setup/two-factor (never the password), a 6-digit code checked before sending, the
// refusals of the code on that step, the others back on the form; then the rescue key with the
// recovery codes and the session the setup opened.
// Also the privacy lines (wizard, user dialog) and the two-factor enrolment guide.
//
//   node backend/tests/test_setup_wizard.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
}
const EN = LOCALES.en;
const fill = (text, params) => text.replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
const t = (key, params = {}) => (key in EN ? fill(EN[key], params) : key);
// the page language, as js/login_i18n.js keeps it
let current = 'it';
const tr = (key, params = {}) => (key in LOCALES[current] ? fill(LOCALES[current][key], params) : key);
const flush = async () => { for (let i = 0; i < 6; i += 1) await new Promise(resolve => setImmediate(resolve)); };

// ---- a tiny DOM: elements by id, read from the HTML the module writes ----
const byId = {};
const html = [];
function element(tag, attrs = '') {
    const listeners = {};
    const el = {
        tagName: tag.toUpperCase(), dataset: {}, attributes: {}, children: [], style: {}, className: '',
        value: '', checked: false, disabled: false, required: false, textContent: '', next: null,
        hidden: /\shidden(\s|$)/.test(attrs),
        setAttribute(name, value) { this.attributes[name] = String(value); },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        fire(type, event = {}) { return Promise.all((listeners[type] || []).map(fn => fn({ type, ...event }))); },
        insertAdjacentElement(where, other) { this.next = other; },
        replaceChildren(...items) { this.children = items; },
        appendChild(child) { this.children.push(child); if (child.id) byId[child.id] = child; },
        get innerHTML() { return this._html || ''; },
        set innerHTML(value) {
            this._html = value;
            html.push(value);
            for (const m of value.matchAll(/<(\w+)([^>]*?)\sid="([^"]+)"([^>]*)>/g)) byId[m[3]] = element(m[1], `${m[2]} ${m[4]}`);
        },
    };
    return el;
}

const scripts = [];
const container = element('div');
container.parentNode = element('div');
byId['login-form-container'] = container;
let onReady = null;
const docListeners = {};
// the login page modules the wizard loads run as soon as they are appended
const RUN = ['setup_language_step.js', 'setup_kind_step.js', 'setup_totp_step.js', 'setup_identity.js', 'setup_rescue_key.js', 'password_policy.js'];
function appendScript(el) {
    scripts.push(el);
    const file = RUN.find(name => String(el.src).startsWith(`js/${name}`));
    if (file) setImmediate(() => { new Function('window', read(`frontend/js/${file}`))(window); el.onload(); });
}
const stylesheets = [];
global.document = {
    createElement: tag => element(tag),
    createTextNode: text => ({ textContent: text }),
    getElementById: id => byId[id] || null,
    addEventListener(type, fn) { (docListeners[type] = docListeners[type] || []).push(fn); },
    head: { appendChild: el => stylesheets.push(el.href) },
    body: { appendChild: el => { if (el.tagName === 'SCRIPT') appendScript(el); else if (el.id) byId[el.id] = el; } },
};
Object.defineProperty(globalThis, 'navigator', { value: { languages: ['fr-CH', 'de-DE'], language: 'fr-CH' }, configurable: true, writable: true });
const stored = {};
global.localStorage = { setItem(key, value) { stored[key] = value; }, getItem(key) { return key in stored ? stored[key] : null; } };

const POLICY = { enabled: true, min_length: 14, min_classes: 3, block_common: true, block_username: true };
const sent = [];
const enrolments = [];
let answer = null;
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
let enrolmentAnswer = { ok: true, status: 200, json: async () => ({ secret: SECRET, otpauth_uri: `otpauth://totp/Omnia-Network%3Aanna.rossi?secret=${SECRET}`,
    qr_svg: '<svg xmlns="http://www.w3.org/2000/svg"></svg>', enrolment: 'sb1:sealed', expires_in: 1800 }) };
global.fetch = async (url, options = {}) => {
    if (url === '/api/setup/status') return { ok: true, json: async () => ({ initialized: false, can_setup: true, setup_code_required: true }) };
    if (url === '/api/security/password-policy') return { ok: true, json: async () => POLICY };
    if (url === 'js/locales/en.json') return { ok: true, json: async () => EN };
    if (url === '/api/setup/two-factor') {
        enrolments.push(JSON.parse(options.body));
        return enrolmentAnswer;
    }
    assert.strictEqual(url, '/api/setup/initialize');
    sent.push(JSON.parse(options.body));
    return answer;
};

const window = {
    location: { protocol: 'http:', href: 'login.html' },
    btoa: text => Buffer.from(text, 'binary').toString('base64'),
    OmniaLoginI18n: {
        lang: current, ready: Promise.resolve(), t: tr, picks: [],
        setLanguage(lang, byUser) {
            this.lang = current = lang;
            this.picks.push([lang, Boolean(byUser)]);
            this.ready = Promise.resolve().then(() => (docListeners['omnia-login-language'] || []).forEach(fn => fn({ detail: { lang } })));
            return this.ready;
        },
    },
    addEventListener(type, fn) { if (type === 'DOMContentLoaded') onReady = fn; },
};
new Function('window', read('frontend/js/setup_and_recovery.js'))(window);

const $ = id => byId[id];
async function type(id, value) {
    $(id).value = value;
    await $(id).fire('input');
}
// the kind is its own step: back from the form to the cards, then a click on one
async function choose(kind) {
    if ($('setup-form-back') && $('setup-form')) {
        await $('setup-form-back').fire('click');
        await flush();
    }
    await $(`setup-kind-${kind}`).fire('click');
    await flush();
}
async function submit() {
    await $('setup-form').fire('submit', { preventDefault() {} });
    await flush();
}
async function sendCode(code) {
    $('setup-totp-code').value = code;
    await $('setup-totp-form').fire('submit', { preventDefault() {} });
    await flush();
}
const error = () => ($('setup-error').hidden ? null : $('setup-error').textContent);
const unescape = text => text.replace(/&(amp|lt|gt|quot|#039);/g, (m, c) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#039': "'" })[c]);
// set by the step itself (textContent) or drawn with the step (its markup)
const totpError = () => {
    const box = $('setup-totp-error');
    if (box.hidden) return null;
    if (box.textContent) return box.textContent;
    const drawn = /id="setup-totp-error" class="setup-error">([^<]*)</.exec($('setup-wizard-card').innerHTML);
    return drawn ? unescape(drawn[1]) : null;
};
const onTotpStep = () => !!$('setup-wizard-card').innerHTML.includes('id="setup-totp-form"');

(async () => {
    await onReady();
    await flush();
    const wizard = $('setup-wizard-card');
    assert.ok(wizard, 'the wizard is shown on an empty installation');
    assert.strictEqual(container.style.display, 'none');
    assert.ok(stylesheets.some(href => href.startsWith('css/setup_wizard.css')), 'its stylesheet is added (login.html is frozen)');

    // step 1, the language: the browser's (fr-CH) preselected and the page already in it, nothing else yet
    const i18n = window.OmniaLoginI18n;
    assert.deepStrictEqual(i18n.picks, [['fr', false]]);
    const first = wizard.innerHTML;
    assert.ok(!$('setup-form') && !first.includes('setup-kind-company'), 'the language comes first');
    for (const name of ['Italiano', 'Deutsch', 'English', 'Français', 'Español']) assert.ok(first.includes(`>${name}</button>`), name);
    assert.ok(/id="setup-lang-fr"[^>]*class="setup-lang-option is-selected"/.test(first), 'browser language highlighted');
    assert.strictEqual((first.match(/is-selected/g) || []).length, 1);
    const escHtml = v => String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    for (const key of ['setup.language.title', 'setup.language.prompt', 'setup.language.later_hint']) {
        assert.ok(first.includes(escHtml(EN[key])), `${key} in English whatever the browser language`);
        assert.ok(!first.includes(escHtml(LOCALES.fr[key])), `${key} not in the browser language`);
    }
    const step = window.OmniaSetupRecovery.languageStep;
    assert.strictEqual(step.preferred(['pt-BR', 'ja']), 'en', 'English when none of the five matches');
    assert.strictEqual(step.preferred([]), 'en');
    assert.strictEqual(step.preferred(['DE-at', 'fr']), 'de', 'first match on the two-letter code');
    // one click chooses: the page switches (remembered for the login page) and the two cards follow in English
    await $('setup-lang-en').fire('click');
    await flush();
    assert.deepStrictEqual(i18n.picks[i18n.picks.length - 1], ['en', true]);
    console.log('ok   language step first and in English, browser language preselected, English fallback');

    // step 2: two big cards, a building and a house, nothing to fill yet
    const cards = wizard.innerHTML;
    assert.ok(!$('setup-form') || !cards.includes('id="setup-form"'), 'the kind comes before the form');
    assert.ok(cards.includes(escHtml(EN['setup.wizard.kind_legend'])) && cards.includes(escHtml(EN['setup.wizard.kind_intro'])));
    assert.ok(/<button type="button" id="setup-kind-company" class="setup-kind-card"/.test(cards) && /id="setup-kind-private" class="setup-kind-card"/.test(cards));
    assert.ok(cards.includes(escHtml(EN['setup.wizard.kind_company_hint'])) && cards.includes(escHtml(EN['setup.wizard.kind_private_hint'])));
    assert.strictEqual((cards.match(/<svg class="setup-kind-icon"/g) || []).length, 2, 'one icon per card');
    assert.ok(!/style="/.test(cards), 'no inline styles on the cards');
    await $('setup-kind-company').fire('click');
    await flush();
    console.log('ok   two cards for company and private use');

    // no e-mail field, no default organisation or "admin" user
    const markup = wizard.innerHTML;
    assert.ok($('setup-form') && markup.includes(escHtml(EN['setup.wizard.account_title_company'])));
    assert.ok(!/type="email"|id="setup-e-?mail"/i.test(markup), 'no e-mail field');
    assert.ok(!/Omnia Enterprise LAN|value="admin"/.test(markup), 'no defaults');
    assert.ok(!/api_key/.test(read('frontend/js/setup_and_recovery.js')));
    assert.ok(!/type="password"/.test(markup) && (markup.match(/class="omnia-secret" autocomplete="off" spellcheck="false"/g) || []).length === 2);
    console.log('ok   no e-mail field and no defaults');

    // the company name only for a company; the installation code because the server asked for it
    assert.deepStrictEqual([$('setup-org-group').hidden, markup.includes('id="setup-org"') && /id="setup-org"[^>]*required/.test(markup)], [false, true]);
    assert.ok($('setup-code') && markup.includes(escHtml(EN['setup.wizard.setup_code_hint'])), 'installation code asked from another computer');
    await choose('private');
    assert.ok($('setup-org-group').hidden && wizard.innerHTML.includes(escHtml(EN['setup.wizard.account_title_private'])));
    console.log('ok   company / private switch');

    // the username follows the names (folded to [a-z0-9._-]) until the person edits it
    await type('setup-first-name', 'Jürgen');
    assert.strictEqual($('setup-username').value, 'jurgen');
    await type('setup-last-name', 'Müller-Lüdenscheidt');
    assert.strictEqual($('setup-username').value, 'jurgen.muller-ludenscheidt');
    await type('setup-first-name', 'Maria Grazia');
    await type('setup-last-name', "D'Angelo");
    assert.strictEqual($('setup-username').value, 'maria-grazia.dangelo');
    await type('setup-first-name', 'Æsa Øster');
    await type('setup-last-name', 'Straße');
    assert.strictEqual($('setup-username').value, 'aesa-oster.strasse');
    await type('setup-last-name', 'x'.repeat(80));
    assert.strictEqual($('setup-username').value.length, 64);
    await type('setup-username', 'boss');
    await type('setup-first-name', 'Anna');
    await type('setup-last-name', 'Rossi');
    assert.strictEqual($('setup-username').value, 'boss', 'an edited username stays the person\'s');
    await type('setup-username', '');
    await type('setup-first-name', 'Anna');
    assert.strictEqual($('setup-username').value, 'anna.rossi', 'an emptied username follows the names again');
    await type('setup-username', 'boss');
    console.log('ok   username proposal and manual override');

    // a language change redraws the wizard in that language and keeps what was typed, kind included
    await choose('company');
    await type('setup-org', 'Acme');
    await i18n.setLanguage('it', true);
    await flush();
    assert.ok(wizard.innerHTML.includes(LOCALES.it['setup.wizard.account_title_company']), 'redrawn in Italian');
    assert.deepStrictEqual([$('setup-first-name').value, $('setup-last-name').value, $('setup-username').value, $('setup-org').value],
        ['Anna', 'Rossi', 'boss', 'Acme']);
    assert.strictEqual($('setup-org-group').hidden, false);
    await type('setup-first-name', 'Anna');
    assert.strictEqual($('setup-username').value, 'boss', 'still the person\'s username');
    await i18n.setLanguage('en', true);
    await flush();
    await type('setup-org', '');
    await choose('private');
    console.log('ok   re-render on a language change');

    // the password rules come from the server's policy (14 characters here, not a built-in 12)
    await flush();
    const rules = $('setup-password').next.children.map(item => item.textContent);
    assert.deepStrictEqual(rules, [t('password_policy.rule.length', { min: 14 }), t('password_policy.rule.classes', { min: 3 }),
        t('password_policy.rule.common'), t('password_policy.rule.username')]);
    console.log('ok   password rules shown from the policy');

    // checked as the server checks them, with the texts of the fixed codes
    const strong = 'Tram-Verde-Lago-42';
    await type('setup-password', strong);
    await type('setup-password-confirm', strong);
    await type('setup-username', 'Boss');
    await submit();
    assert.strictEqual(error(), EN['setup.error.username_invalid']);
    await type('setup-username', 'anna.rossi');
    await choose('company');
    await submit();
    assert.strictEqual(error(), EN['setup.error.organization_required']);
    await type('setup-org', 'A');
    await submit();
    assert.strictEqual(error(), EN['setup.error.organization_invalid']);
    await type('setup-first-name', ' ');
    await submit();
    assert.strictEqual(error(), EN['setup.error.first_name_invalid']);
    await type('setup-first-name', 'Anna');
    assert.strictEqual(sent.length + enrolments.length, 0, 'nothing sent while a field is wrong');

    // the QR is asked with the username and the installation code, never the password; a wrong code stays on the form
    const evil = '<img src=x onerror=alert(1)>';
    await type('setup-org', evil);
    await type('setup-code', 'abcd');
    const goodEnrolment = enrolmentAnswer;
    enrolmentAnswer = { ok: false, status: 403, json: async () => ({ detail: 'Setup code missing or wrong.', code: 'setup_code_invalid' }) };
    await submit();
    assert.strictEqual(error(), EN['setup.error.setup_code']);
    assert.deepStrictEqual(enrolments.pop(), { username: 'anna.rossi', setup_code: 'abcd' });
    enrolmentAnswer = goodEnrolment;
    await submit();
    assert.deepStrictEqual(enrolments.pop(), { username: 'anna.rossi', setup_code: 'abcd' });
    assert.ok(onTotpStep(), 'the two-step verification step follows the form');
    const qrStep = wizard.innerHTML;
    assert.ok(qrStep.includes(`src="data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>').toString('base64')}"`), 'the QR as an image');
    assert.ok(!qrStep.includes('<svg xmlns'), 'the server SVG never as markup');
    assert.ok(qrStep.includes('JBSW Y3DP EHPK 3PXP'), 'the secret as text, in groups');
    assert.ok(!qrStep.includes(strong), 'the password is nowhere on the step');
    for (const key of ['setup.totp.title', 'setup.totp.qr_note', 'two_factor.guide.step_app', 'two_factor.setup_manual']) assert.ok(qrStep.includes(escHtml(EN[key])), key);
    assert.ok(!/style="/.test(qrStep), 'no inline styles');
    console.log('ok   QR step: image, secret as text, no password, installation code asked first');

    // a code is 6 digits before anything is sent
    await sendCode('12a45');
    assert.strictEqual(totpError(), EN['setup.totp.code_format']);
    assert.strictEqual(sent.length, 0);
    // a wrong code stays on the step
    answer = { ok: false, status: 400, json: async () => ({ detail: 'totp_code_invalid', code: 'totp_code_invalid' }) };
    await sendCode('123456');
    assert.ok(onTotpStep() && totpError() === EN['setup.error.totp_code_invalid']);
    assert.deepStrictEqual(sent.pop(), { language: 'en', install_kind: 'company', first_name: 'Anna', last_name: 'Rossi', username: 'anna.rossi',
        password: strong, setup_code: 'abcd', totp_enrolment: 'sb1:sealed', totp_code: '123456', organization_name: evil });
    // a refusal of a field goes back to the form, in words; the QR is kept for the same username
    answer = { ok: false, status: 400, json: async () => ({ detail: 'last_name_invalid', code: 'last_name_invalid' }) };
    await sendCode('234567');
    sent.pop();
    assert.ok(!onTotpStep() && error() === EN['setup.error.last_name_invalid']);
    assert.strictEqual($('setup-org').value, evil, 'what was typed is kept');
    // the server's own (untranslated) words are never shown: its status picks the text
    const refusals = [
        [403, 'System is already initialized and sealed. Setup cannot be re-run.', 'setup.error.sealed'],
        [403, 'Setup code missing or wrong.', 'setup.error.setup_code'],
        [429, 'Too many wrong setup codes. Try again in 60 seconds.', 'setup.error.too_many'],
        [500, 'Failed to initialize system: disk full', 'setup.wizard.failed'],
    ];
    for (const [status, detail, key] of refusals) {
        await submit();
        assert.ok(onTotpStep(), 'straight to the QR: the same username keeps its QR');
        answer = { ok: false, status, json: async () => ({ detail }) };
        await sendCode('345678');
        sent.pop();
        assert.strictEqual(error(), EN[key], `${status} ${detail}`);
    }
    assert.strictEqual(enrolments.length, 0, 'no new QR was asked');
    // an expired QR: back on the form, a new one with the next "Next"
    await submit();
    answer = { ok: false, status: 400, json: async () => ({ detail: 'totp_enrolment_invalid', code: 'totp_enrolment_invalid' }) };
    await sendCode('456789');
    sent.pop();
    assert.strictEqual(error(), EN['setup.error.totp_enrolment_invalid']);
    await submit();
    assert.strictEqual(enrolments.length, 1, 'a new QR');
    enrolments.pop();
    console.log('ok   field checks and refusals by code, on the step they belong to');

    // private use sends no company name; the next screen shows the name as text only, the recovery codes and enters with the session
    await sendCode('000000');
    sent.pop();
    await choose('private');
    await submit();
    enrolments.splice(0);
    const profile = { username: 'anna.rossi', role: 'Administrator', assigned_location: '', token: 'never-kept' };
    answer = { ok: true, status: 200, json: async () => ({ success: true, rescue_key: 'OMNIA-RESCUE-AAAA-BBBB-CCCC-DDDD', organization_name: evil,
        recovery_codes: ['AAAA-BBBB-CCCC-DDDD', '<b>EEEE</b>'], profile }) };
    await sendCode('567890');
    const body = sent.pop();
    assert.ok(!('organization_name' in body) && !('email' in body), JSON.stringify(body));
    assert.deepStrictEqual([body.install_kind, body.language, body.totp_code], ['private', 'en', '567890']);
    const modal = html[html.length - 1];
    assert.ok(modal.includes('rescue-installation-name') && !modal.includes('<img src=x'), 'the name never goes into HTML');
    assert.strictEqual($('rescue-installation-name').textContent, evil);
    assert.ok(modal.includes('<li>AAAA-BBBB-CCCC-DDDD</li>') && modal.includes('&lt;b&gt;EEEE&lt;/b&gt;'), 'recovery codes shown, escaped');
    assert.ok(!/style="/.test(modal), 'no inline styles on the last screen');
    $('enter-omnia-btn').onclick();
    await flush();
    assert.strictEqual(window.location.href, 'index.html');
    assert.deepStrictEqual(JSON.parse(stored.omnia_user), { username: 'anna.rossi', role: 'Administrator', assigned_location: '' }, 'no token kept');
    console.log('ok   private use, the name escaped, recovery codes and the session of the setup');

    // texts in five languages
    const keys = Object.keys(EN).filter(k => /^setup\.(error\.|language\.|totp\.|wizard\.(kind_|first_name|last_name|username_hint|account_|back|next)|rescue\.installation_label)/.test(k));
    assert.strictEqual(keys.length, 38, keys.join(' '));
    for (const lang of Object.keys(LOCALES)) {
        for (const key of keys) assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
        assert.ok(!('setup.wizard.email_label' in LOCALES[lang]), `${lang}: e-mail texts removed`);
    }
    console.log('ok   texts in five languages');

    // the privacy lines: the wizard (near the names), the user dialog, the two-factor guide (both screens)
    assert.ok(markup.indexOf(EN['setup.wizard.privacy_note']) < markup.indexOf('setup-first-name'), 'privacy line before the names');
    const twoFactor = read('frontend/js/login_two_factor.js');
    assert.ok(/GUIDE_STEPS\.map\(key => `<li>\$\{esc\(t\(key\)\)\}<\/li>`\)/.test(twoFactor) && twoFactor.includes("${esc(t('guide.privacy_note'))}"), 'login guide escaped');
    for (const step of ['step_app', 'step_scan', 'step_code', 'step_recovery']) {
        assert.ok(twoFactor.includes(`'guide.${step}'`), step);
        assert.ok(read('frontend/js/views/settings_account_security.js').includes(`\${esc(t('two_factor.guide.${step}'))}`), `account screen ${step}`);
    }
    assert.ok(read('frontend/js/views/settings_modals.js').includes("escapeHTML(t('settings.modals.privacy_note'))"), 'user dialog line escaped');
    const privacyKeys = ['setup.wizard.privacy_note', 'settings.modals.privacy_note', 'two_factor.guide.privacy_note',
        'two_factor.guide.step_app', 'two_factor.guide.step_scan', 'two_factor.guide.step_code', 'two_factor.guide.step_recovery'];
    for (const lang of Object.keys(LOCALES)) {
        for (const key of privacyKeys) assert.ok(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
        assert.ok(/Aegis/.test(LOCALES[lang]['two_factor.guide.step_app']) && /2FAS/.test(LOCALES[lang]['two_factor.guide.step_app'])
            && /Bitwarden/.test(LOCALES[lang]['two_factor.guide.step_app']) && /Proton Pass/.test(LOCALES[lang]['two_factor.guide.step_app']), `${lang}: app examples`);
        assert.ok(/\b6\b/.test(LOCALES[lang]['two_factor.guide.step_code']), `${lang}: 6 digits`);
        assert.ok(!('two_factor.setup_scan' in LOCALES[lang]), `${lang}: the old one-line guide is gone`);
    }
    console.log('ok   privacy lines and two-factor guide: present, escaped, five languages');
    console.log('\nsetup wizard: all tests passed');
    process.exit(0);
})().catch(err => {
    console.error(err);
    process.exit(1);
});
