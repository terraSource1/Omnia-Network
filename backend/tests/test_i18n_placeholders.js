// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Named placeholders in t() and tOpt() (frontend/js/i18n.js)
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const storage = {};
const windowMock = {
    currentLang: 'it',
    addEventListener: () => {},
    omniaLocales: {
        it: {
            'scanner.found': 'Trovati {count} dispositivi', 'plain': 'Testo {senza} parametri',
            'server_msg.test.cti': '{details} [CTI: {feed}]', 'server_msg.test.port': 'Porta {port} aperta su {target}',
        },
        en: { 'scanner.found': 'Found {count} devices', 'only.en': 'Host {ip} isolated' },
    },
};
const documentMock = { readyState: 'loading', addEventListener: () => {}, documentElement: {} };
const localStorageMock = { getItem: (k) => storage[k] || null, setItem: (k, v) => { storage[k] = v; } };
// i18n.js downloads the locale JSON files; a fetch that never settles keeps the dictionaries above
const fetchMock = () => new Promise(() => {});

const code = fs.readFileSync(path.join(__dirname, '../../frontend/js/i18n.js'), 'utf8');
new Function('window', 'document', 'localStorage', 'fetch', code)(windowMock, documentMock, localStorageMock, fetchMock);
const { t, tOpt, serverText } = windowMock;

assert.strictEqual(t('scanner.found', { count: 3 }), 'Trovati 3 dispositivi');
assert.strictEqual(t('scanner.found', { count: 0 }), 'Trovati 0 dispositivi');
// English fallback is filled too
assert.strictEqual(t('only.en', { ip: '10.0.0.1' }), 'Host 10.0.0.1 isolated');
// A missing param leaves its placeholder visible; no params leaves the text untouched
assert.strictEqual(t('scanner.found', {}), 'Trovati {count} dispositivi');
assert.strictEqual(t('plain'), 'Testo {senza} parametri');
// Values are inserted as given (callers escape), and are not re-scanned for placeholders
assert.strictEqual(t('only.en', { ip: '<b>{ip}</b>' }), 'Host <b>{ip}</b> isolated');
// Only own properties count
assert.strictEqual(t('scanner.found', Object.create({ count: 9 })), 'Trovati {count} dispositivi');
// Unknown keys come back as the key; tOpt returns ''
assert.strictEqual(t('missing.key', { count: 1 }), 'missing.key');
assert.strictEqual(tOpt('missing.key', { count: 1 }), '');
assert.strictEqual(tOpt('scanner.found', { count: 2 }), 'Trovati 2 dispositivi');
// Existing .replace('{ip}', ...) callers keep working
assert.strictEqual(t('only.en').replace('{ip}', '1.2.3.4'), 'Host 1.2.3.4 isolated');

// serverText(msg, oldText): a server code in the user's language, nested codes first, else the old text
const port = { code: 'test.port', params: { port: 22, target: '<b>x</b>' } };
assert.strictEqual(serverText(port, 'Port 22 OFFEN'), 'Porta 22 aperta su <b>x</b>');
assert.strictEqual(serverText({ code: 'test.cti', params: { details: port, feed: 'abuse' } }, 'old'), 'Porta 22 aperta su <b>x</b> [CTI: abuse]');
assert.strictEqual(serverText({ code: 'test.unknown_code', params: {} }, 'Testo vecchio'), 'Testo vecchio');
assert.strictEqual(serverText(null, 'Testo vecchio'), 'Testo vecchio');
assert.strictEqual(serverText(undefined, undefined), '');
assert.strictEqual(serverText('plain text'), 'plain text');
assert.strictEqual(serverText({ code: 'test.port', params: { port: null } }, 'x'), 'Porta  aperta su {target}');

console.log('i18n placeholders: all tests passed');
