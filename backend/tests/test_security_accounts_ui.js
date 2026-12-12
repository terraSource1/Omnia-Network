// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19l, security and accounts UI with the API mocked:
// - Threat center "Quarantined devices" (threat_quarantine.js): rows escaped, the firewall badge
//   from a fixed list, "Unblock" only for Admins, asks first and posts {ip, mac}; cancel sends nothing.
// - Omnia Scan "Quarantined files" (file_quarantine.js): Admin only, rows escaped, restore and delete
//   ask first and call the right route, a refusal code shows its own text.
// - "Change password" (my_password.js): masked text fields, never type="password", mismatch and
//   unmet rules stop before the request, the body sent, the refusal texts.
// - The setup wizard checks the password policy instead of "8 characters"; no Google dork is left.
//
//   node backend/tests/test_security_accounts_ui.js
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
let admin = true;
let confirmAnswer = true;
let confirms = 0;
const toasts = [];
const elements = {};
function el(id) {
    if (!elements[id]) elements[id] = { id, innerHTML: '', value: '', textContent: '', hidden: true, disabled: false, style: {}, focus() {} };
    return elements[id];
}
const windowMock = {
    canDo: level => level === 'admin' && admin,
    showConfirmDialog: async () => { confirms += 1; return confirmAnswer; },
    showToast: (text, kind) => toasts.push([text, kind]),
    hideModalOverlay: () => { el('modal-overlay').style.display = 'none'; },
};
global.window = windowMock;
global.document = { getElementById: el };
global.console = { ...console, debug: () => {} };
function answer(method, url) {
    const found = answers[`${method} ${url}`];
    if (found instanceof Error) throw found;
    return found;
}
global.Omnia = {
    api: {
        get: async url => { calls.push(['GET', url]); return answer('GET', url); },
        post: async (url, body, opts) => { calls.push(['POST', url, body, opts]); return answer('POST', url); },
        delete: async (url, body, opts) => { calls.push(['DELETE', url, body, opts]); return answer('DELETE', url); },
    },
    // stored texts are shown as they are here (frontend/js/stored_values.js translates the German ones)
    storedValues: { text: value => String(value) },
};

for (const file of ['threat_quarantine.js', 'file_quarantine.js', 'my_password.js']) {
    new Function('window', read(`frontend/js/views/${file}`))(windowMock);
}

const EVIL = '<img src=x onerror=alert(1)>';

function reset() {
    calls.length = 0;
    toasts.length = 0;
    confirms = 0;
    confirmAnswer = true;
    admin = true;
}

async function main() {
    console.log('--- TEST 1: quarantined devices are listed escaped with the firewall badge ---');
    reset();
    answers['GET /api/security/quarantined'] = { devices: [
        { mac_address: 'AA:BB:CC:00:00:01', ip_address: '10.0.0.5', hostname: EVIL, vendor: 'Acme', reason: EVIL, isolated_at: '2026-11-12 08:00:00', isolated_by: 'boss', enforcement: 'firewall' },
        { mac_address: 'IP-10.0.0.6', ip_address: '10.0.0.6', hostname: 'None', reason: 'scan', isolated_at: '', enforcement: 'recorded_only' },
        { mac_address: 'AA:BB:CC:00:00:03', ip_address: '10.0.0.7', reason: 'old', enforcement: '"><script>' },
    ] };
    const devSlot = el('tn-quarantine-slot');
    await Omnia.threatNews.quarantine.mount(devSlot);
    let html = devSlot.innerHTML;
    assert(!html.includes('<img') && !html.includes('<script'), 'device data is escaped');
    assert(html.includes('tn-q-firewall') && html.includes(EN['threatnews.quarantine.enforcement.firewall']));
    assert(html.includes('tn-q-recorded_only') && html.includes(EN['threatnews.quarantine.enforcement.recorded_only']));
    assert(html.includes('tn-q-unknown'), 'an unknown value shows "unknown"');
    assert.strictEqual((html.match(/Omnia\.threatNews\.quarantine\.unblock/g) || []).length, 3);
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: "Unblock" asks first, then posts {ip, mac} (no mac for an IP- key) ---');
    confirmAnswer = false;
    await Omnia.threatNews.quarantine.unblock(1);
    assert.strictEqual(confirms, 1);
    assert(!calls.some(c => c[0] === 'POST'), 'cancel sends nothing');
    confirmAnswer = true;
    await Omnia.threatNews.quarantine.unblock(1);
    let post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual(post.slice(0, 3), ['POST', '/api/security/threats/unblock', { ip: '10.0.0.6', mac: null }]);
    calls.length = 0;
    await Omnia.threatNews.quarantine.unblock(0);
    post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual(post[2], { ip: '10.0.0.5', mac: 'AA:BB:CC:00:00:01' });
    assert(toasts.some(([, kind]) => kind === 'success'));
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: below Admin the list shows, without "Unblock" ---');
    reset();
    admin = false;
    await Omnia.threatNews.quarantine.mount(devSlot);
    assert(!devSlot.innerHTML.includes('quarantine.unblock') && devSlot.innerHTML.includes('10.0.0.5'));
    await Omnia.threatNews.quarantine.unblock(0);
    assert(!calls.some(c => c[0] === 'POST') && confirms === 0);
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: quarantined files: Admin only, escaped ---');
    reset();
    const API = '/api/security/quarantined-files';
    answers[`GET ${API}`] = { total: 2, items: [
        { id: 4, original_path: `/srv/share/${EVIL}.exe`, size: 2048, sha256: 'ab'.repeat(32), detection: EVIL, quarantined_at: '2026-11-12T08:00:00', present: true },
        { id: 5, original_path: '/srv/gone.bin', size: 10, sha256: 'cd'.repeat(32), detection: 'yara:X', quarantined_at: '', present: false },
    ] };
    const fileSlot = el('dirscan-quarantine-slot');
    admin = false;
    await Omnia.dirScan.quarantine.mount(fileSlot);
    assert.strictEqual(fileSlot.innerHTML, '');
    assert(!calls.length, 'nothing is asked below Admin');
    admin = true;
    await Omnia.dirScan.quarantine.mount(fileSlot);
    html = fileSlot.innerHTML;
    assert(!html.includes('<img'), 'paths and detections are escaped');
    assert(html.includes('2.0 KB') && html.includes('ab'.repeat(32)));
    assert.strictEqual((html.match(/quarantine\.restore/g) || []).length, 1, 'restore only when the stored file is there');
    assert.strictEqual((html.match(/quarantine\.remove/g) || []).length, 2);
    assert(html.includes(EN['dirscan.qfiles.missing']));
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: restore and delete ask first and call their routes ---');
    calls.length = 0;
    confirmAnswer = false;
    await Omnia.dirScan.quarantine.restore(4);
    await Omnia.dirScan.quarantine.remove(4);
    assert.strictEqual(confirms, 2);
    assert(!calls.some(c => c[0] !== 'GET'), 'cancel sends nothing');
    confirmAnswer = true;
    answers[`POST ${API}/4/restore`] = { ok: false, status: 409, data: { detail: 'restore_target_exists', code: 'restore_target_exists' } };
    await Omnia.dirScan.quarantine.restore(4);
    const restore = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual([restore[1], restore[3]], [`${API}/4/restore`, { withStatus: true }]);
    assert.deepStrictEqual(toasts.pop(), [EN['dirscan.qfiles.error.restore_target_exists'], 'error']);
    answers[`DELETE ${API}/4`] = { ok: true, status: 200, data: { success: true } };
    await Omnia.dirScan.quarantine.remove(4);
    assert(calls.some(c => c[0] === 'DELETE' && c[1] === `${API}/4`));
    assert.strictEqual(toasts.pop()[1], 'success');
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: "Change password" form: masked text fields only ---');
    reset();
    global.currentUser = { username: 'anna' };
    let attached = null;
    let unmetRules = [];
    Omnia.passwordPolicy = {
        load: async () => ({ enabled: true }),
        evaluate: () => unmetRules.map(text => ({ state: 'unmet', text })),
        attach: (input, opts) => { attached = [input, opts.username()]; },
        refusalText: reasons => `refused: ${reasons.join(',')}`,
    };
    Omnia.nav.myPassword.openModal();
    html = el('modal-content-area').innerHTML;
    assert(!/type=["']?password/i.test(html), 'never type="password"');
    assert.strictEqual((html.match(/type="text" class="omnia-secret" autocomplete="off" spellcheck="false"/g) || []).length, 3);
    assert(html.includes('data-on-submit="Omnia.nav.myPassword.submit"'));
    assert.strictEqual(el('modal-overlay').style.display, 'flex');
    assert.deepStrictEqual(attached, [el('my-pwd-new'), 'anna'], 'the meter is on the new password');
    console.log('✔ Test 6 PASSED');

    console.log('--- TEST 7: mismatch and unmet rules stop before the request ---');
    el('my-pwd-current').value = 'Old-Pass-4821!';
    el('my-pwd-new').value = 'Fresh-Route-9917?';
    el('my-pwd-confirm').value = 'Fresh-Route-9917!';
    await Omnia.nav.myPassword.submit();
    assert.strictEqual(el('my-pwd-error').textContent, EN['my_password.mismatch']);
    el('my-pwd-confirm').value = 'Fresh-Route-9917?';
    unmetRules = ['At least 12 characters'];
    await Omnia.nav.myPassword.submit();
    assert.strictEqual(el('my-pwd-error').textContent, 'At least 12 characters');
    assert(!calls.length);
    console.log('✔ Test 7 PASSED');

    console.log('--- TEST 8: the request, its refusals and success ---');
    unmetRules = [];
    const ME = '/api/auth/me/password';
    answers[`POST ${ME}`] = { ok: false, status: 400, data: { detail: 'current_password_wrong' } };
    await Omnia.nav.myPassword.submit();
    assert.deepStrictEqual(calls[0].slice(1), [ME, { current_password: 'Old-Pass-4821!', new_password: 'Fresh-Route-9917?' }, { withStatus: true }]);
    assert.strictEqual(el('my-pwd-error').textContent, EN['my_password.error.current_password_wrong']);
    answers[`POST ${ME}`] = { ok: false, status: 429, data: { detail: 'too_many_attempts' } };
    await Omnia.nav.myPassword.submit();
    assert.strictEqual(el('my-pwd-error').textContent, EN['my_password.error.too_many_attempts']);
    answers[`POST ${ME}`] = { ok: false, status: 400, data: { detail: 'weak_password', reasons: ['common'] } };
    await Omnia.nav.myPassword.submit();
    assert.strictEqual(el('my-pwd-error').textContent, 'refused: common');
    answers[`POST ${ME}`] = { ok: true, status: 200, data: { success: true } };
    await Omnia.nav.myPassword.submit();
    assert.strictEqual(el('modal-overlay').style.display, 'none');
    assert.deepStrictEqual(toasts.pop(), [EN['my_password.saved'], 'success']);
    console.log('✔ Test 8 PASSED');

    console.log('--- TEST 9: setup wizard, dork, SERVER target and texts in five languages ---');
    const setup = read('frontend/js/setup_and_recovery.js');
    assert(!/length\s*<\s*8\b/.test(setup) && !setup.includes('pwdTooShort'), 'no hard-coded 8-character rule');
    assert(setup.includes('await unmetPasswordRules(pwd, username)'));
    const ipContext = read('frontend/js/ip_context_security.js');
    assert(!/google\.com|dork/i.test(ipContext), 'nothing sends an address to google.com');
    const scanView = read('frontend/js/views/directory_scan.js') + read('frontend/js/views/directory_scan_actions.js');
    assert(!/server_host|server_password|data-target="server"/.test(scanView), 'no SERVER target');
    const keys = Object.keys(EN).filter(k => /^(my_password\.|threatnews\.quarantine\.|dirscan\.qfiles\.|dirscan\.server_moved)/.test(k)
        || ['auth_hardening.last_admin', 'auth_hardening.cannot_delete_self'].includes(k));
    assert(keys.length > 50, `${keys.length} keys`);
    for (const lang of Object.keys(LOCALES)) {
        for (const key of keys) assert(String(LOCALES[lang][key] || '').trim(), `${lang}: ${key}`);
        assert(!Object.keys(LOCALES[lang]).some(k => k.startsWith('ip_context.audit.dorks.')), `${lang}: dork texts removed`);
    }
    console.log('✔ Test 9 PASSED');
    console.log('ALL SECURITY ACCOUNTS UI TESTS PASSED');
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
