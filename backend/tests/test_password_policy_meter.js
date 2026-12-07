// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19k, part C: the password strength meter (frontend/js/password_policy.js) with
// GET /api/security/password-policy mocked. Checks: each rule met / not met as the server's rule
// says (length, classes, username, too long; the common list stays on the server), switched-off
// rules are not shown, the rule from the server is used, the meter text goes in as text only,
// the `weak_password` refusal in words (part D's self_defense.* texts), the texts in five languages and the new-password fields
// still type="text" class="omnia-secret".
//
//   node backend/tests/test_password_policy_meter.js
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
const t = (key, params = {}) => (key in EN ? EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m)) : key);

// ---- a tiny DOM: elements with listeners, children and dataset ----
function element(tag) {
    const listeners = {};
    return {
        tagName: tag.toUpperCase(),
        dataset: {},
        attributes: {},
        children: [],
        hidden: false,
        value: '',
        className: '',
        textContent: '',
        next: null,
        setAttribute(name, value) { this.attributes[name] = String(value); },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        fire(type) { (listeners[type] || []).forEach(fn => fn({ type })); },
        insertAdjacentElement(where, el) { assert.strictEqual(where, 'afterend'); this.next = el; },
        replaceChildren(...items) { this.children = items; },
        set innerHTML(v) { throw new Error('the meter must not write HTML'); },
    };
}
global.document = { createElement: element };

function load(policyAnswer) {
    let requests = 0;
    const window = { Omnia: {}, t };
    global.fetch = async url => {
        requests += 1;
        assert.strictEqual(url, '/api/security/password-policy');
        return { ok: true, json: async () => policyAnswer };
    };
    new Function('window', read('frontend/js/password_policy.js'))(window);
    return { api: window.Omnia.passwordPolicy, requests: () => requests };
}

const tick = () => new Promise(resolve => setImmediate(resolve));
const states = list => Object.fromEntries(list.children.map(li => [li.dataset.rule, li.dataset.state]));
const DEFAULT = { enabled: true, min_length: 12, min_classes: 3, block_common: true, block_username: true };

(async () => {
    // evaluate: the same verdicts as password_policy.rs for the same examples
    const { api } = load(DEFAULT);
    const verdict = (pw, user) => Object.fromEntries(api.evaluate(DEFAULT, pw, user).map(r => [r.id, r.state]));
    assert.deepStrictEqual(verdict('Short-1a', 'anna'), { length: 'unmet', classes: 'met', common: 'server', username: 'met' });
    assert.deepStrictEqual(verdict('alllowercaseletters', 'anna'), { length: 'met', classes: 'unmet', common: 'server', username: 'met' });
    assert.strictEqual(verdict('Marco-ROSSI-2026', ' Rossi ').username, 'unmet');
    assert.strictEqual(verdict('Ab-Tram-Verde-42', 'ab').username, 'met', 'usernames under 3 characters are not matched');
    assert.strictEqual(verdict('TramVerdeLago42', 'anna').classes, 'met', 'three classes are enough');
    assert.strictEqual(verdict('Übergrößenträger ß 9', 'anna').classes, 'met', 'letters of any alphabet and a space count');
    assert.strictEqual(verdict('Aa1-' + 'x'.repeat(130), 'anna').too_long, 'unmet');
    assert.ok(!('too_long' in verdict('Aa1-' + 'x'.repeat(124), 'anna')), 'exactly 128 is fine');
    assert.deepStrictEqual(api.evaluate({ ...DEFAULT, enabled: false }, 'x', 'x'), [], 'switched off: no rules');
    const relaxed = api.evaluate({ ...DEFAULT, block_common: false, block_username: false }, 'x', 'x').map(r => r.id);
    assert.deepStrictEqual(relaxed, ['length', 'classes']);
    assert.strictEqual(api.evaluate(DEFAULT, '', '')[0].text, 'At least 12 characters');

    // attach: the rule comes from the server, the list follows the typing and the username field
    const custom = load({ ...DEFAULT, min_length: 16, block_common: false });
    const input = element('input');
    const userInput = element('input');
    userInput.value = 'marco';
    const list = custom.api.attach(input, { username: () => userInput.value, usernameInput: userInput });
    assert.strictEqual(input.next, list);
    assert.strictEqual(list.attributes['aria-live'], 'polite');
    await tick();
    assert.strictEqual(custom.requests(), 1);
    // nothing typed yet: every rule neutral, none green or red (V3-11)
    assert.deepStrictEqual(states(list), { length: 'pending', classes: 'pending', username: 'pending' });
    assert.deepStrictEqual(verdict('', 'anna'), { length: 'pending', classes: 'pending', common: 'server', username: 'pending' });
    assert.strictEqual(list.children[0].textContent, 'At least 16 characters');
    input.value = 'Marco-Verde-Lago-42';
    input.fire('input');
    assert.deepStrictEqual(states(list), { length: 'met', classes: 'met', username: 'unmet' });
    userInput.value = 'anna';
    userInput.fire('input');
    assert.deepStrictEqual(states(list), { length: 'met', classes: 'met', username: 'met' });
    assert.strictEqual(custom.api.attach(input, {}), null, 'attached once');
    custom.api.attach(element('input'), {});
    await tick();
    assert.strictEqual(custom.requests(), 1, 'the rule is fetched once per page');

    // optional field (user edit): an empty field means "unchanged", no meter
    const edit = element('input');
    load(DEFAULT).api.attach(edit, { optional: true });
    await tick();
    assert.strictEqual(edit.next.hidden, true);
    edit.value = 'a';
    edit.fire('input');
    assert.strictEqual(edit.next.hidden, false);

    // hostile text stays text: the item gets textContent, never HTML
    const hostile = load(DEFAULT);
    const evil = element('input');
    hostile.api.attach(evil, { username: () => '<img src=x onerror=alert(1)>' });
    await tick();
    evil.value = '<img src=x onerror=alert(1)>';
    evil.fire('input');
    assert.ok(evil.next.children.every(li => li.tagName === 'LI'));

    // the refusal in words with part D's texts (self_defense.*), unknown reasons dropped
    const reasonsText = ids => ids.map(id => t('self_defense.weak_reason.' + id, { max: 128 })).join(', ');
    assert.strictEqual(api.refusalText(['too_short', 'common', 'bogus']),
        t('self_defense.error.weak_password_reasons', { reasons: reasonsText(['too_short', 'common']) }));
    assert.strictEqual(api.refusalText(undefined), t('self_defense.error.weak_password'));
    assert.strictEqual(api.refusalText(['bogus']), t('self_defense.error.weak_password'));
    const source = read('frontend/js/password_policy.js');
    for (const id of ['too_short', 'few_classes', 'common', 'contains_username', 'too_long']) {
        assert.ok(source.includes(`'self_defense.weak_reason.${id}'`), id);
    }

    // every meter text in five languages with the same placeholders
    const keys = Object.keys(EN).filter(k => k.startsWith('password_policy.'));
    assert.strictEqual(keys.length, 5);
    for (const [lang, dict] of Object.entries(LOCALES)) {
        for (const key of keys) {
            assert.ok(dict[key] && dict[key] !== key, `${lang}: ${key}`);
            assert.deepStrictEqual((dict[key].match(/\{\w+\}/g) || []).sort(), (EN[key].match(/\{\w+\}/g) || []).sort(), `${lang}: ${key}`);
        }
    }

    // the new-password fields are still secret text fields, never type="password"
    for (const [file, id] of [['frontend/js/setup_and_recovery.js', 'setup-password'], ['frontend/js/views/settings_modals.js', 'usr-pwd'],
                              ['frontend/js/setup_recovery_modal.js', 'rec-rescue-new-pwd']]) {
        const tag = read(file).match(new RegExp(`<input[^>]*id="${id}"[^>]*>`))[0];
        assert.ok(/type="text"/.test(tag) && /omnia-secret/.test(tag) && /autocomplete="off"/.test(tag) && /spellcheck="false"/.test(tag), `${file} ${id}`);
        assert.ok(read(file).includes(`'${id}'`), `${file} attaches the meter to ${id}`);
    }
    console.log('password policy meter: all tests passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
