// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-net A: "Server on the internet" (frontend/js/views/server_tunnel.js) driven with
// /api/endpoint/server-tunnel mocked. Checks: Admin only; the form posts what was typed; the answer
// shows both commands and configs once, with the warning and the next steps (agent through the
// tunnel URL, SSH with from= the tunnel address); "Done" and a new visit drop the private keys
// from the page and the module; server errors map to their texts; every server value is escaped;
// the list shows public data and removal asks first.
//
//   node backend/tests/test_server_tunnel_ui.js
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
    if (!(key in EN)) throw new Error('missing key ' + key);
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};
const E = (key, params) => escapeHTML(t(key, params));
console.debug = () => {};

// every key of the module exists in the five languages
{
    const src = read('frontend/js/views/server_tunnel.js');
    const keys = new Set(src.match(/'server_tunnel\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    for (const key of ['self_defense.event.server_tunnel_created', 'self_defense.event.server_tunnel_deleted']) keys.add(key);
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
}

const EVIL = '"><img src=x onerror=alert(1)>';
const PRIV_S = 'S'.repeat(43) + '=';
const PRIV_O = 'O'.repeat(43) + '=';
const TUNNEL = {
    id: 4, name: EVIL, endpoint: 'web.example.org', port: 51820, subnet: '10.66.0.0/24', omnia_ip: '10.66.0.1', server_ip: '10.66.0.2',
    omnia_public_key: 'opub' + EVIL, server_public_key: 'spub', created_at: '2026-11-13T10:00:00Z', created_by: 'admin',
    omnia_interface: 'wg-omnia-4', server_interface: 'wg0'
};
const ANSWER = {
    status: 'success', tunnel: TUNNEL,
    server_config: `[Interface]\nPrivateKey = ${PRIV_S}\n`, server_commands: `sudo tee <<'OMNIA_WG_EOF'\nPrivateKey = ${PRIV_S}\nOMNIA_WG_EOF\n`,
    omnia_config: `[Interface]\nPrivateKey = ${PRIV_O}\n`, omnia_commands: `sudo tee <<'OMNIA_WG_EOF'\nPrivateKey = ${PRIV_O}\nOMNIA_WG_EOF\n`
};

// ---- browser stand-ins
let admin = true;
let listReply = [];
let postReply = ANSWER;
let confirmReply = true;
const calls = [];
const toasts = [];
const fields = {};
const win = {
    canDo: () => admin,
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async () => confirmReply,
    location: { protocol: 'http:', port: '8000' }
};
global.document = { getElementById: id => fields[id] || null };
global.Omnia = {
    endpoint: {},
    api: {
        get: async (url, opts) => {
            calls.push(['GET', url, opts]);
            return { ok: true, status: 200, data: { status: 'success', defaults: { subnet: '10.66.0.0/24', port: 51820 }, tunnels: listReply } };
        },
        post: async (url, body) => {
            calls.push(['POST', url, body]);
            if (postReply instanceof Error) throw postReply;
            return postReply;
        },
        delete: async url => {
            calls.push(['DELETE', url]);
            return { status: 'success' };
        }
    }
};
new Function('window', read('frontend/js/views/server_tunnel.js'))(win);
const tunnel = Omnia.endpoint.tunnel;

const type = (values) => {
    for (const [id, value] of Object.entries(values)) fields['server-tunnel-' + id] = { value };
};

(async () => {
    // ---- 1. Admin only: nothing drawn, nothing asked
    const slot = { innerHTML: 'old' };
    admin = false;
    await tunnel.mount(slot);
    assert.strictEqual(slot.innerHTML, '');
    assert.strictEqual(calls.length, 0, 'no request for non-Admins');
    admin = true;

    // ---- 2. the form with the defaults, empty list
    await tunnel.mount(slot);
    assert.deepStrictEqual(calls[0].slice(0, 2), ['GET', '/api/endpoint/server-tunnel']);
    assert.ok(slot.innerHTML.includes(E('server_tunnel.title')) && slot.innerHTML.includes(E('server_tunnel.intro')));
    assert.ok(slot.innerHTML.includes('value="10.66.0.0/24"') && slot.innerHTML.includes('value="51820"'));
    assert.ok(slot.innerHTML.includes(E('server_tunnel.list.empty')));
    assert.ok(!/type="password"/.test(slot.innerHTML));

    // ---- 3. create: the body as typed, both commands once, warning and next steps
    type({ name: ' Website ', endpoint: 'web.example.org', port: '51820', subnet: '10.66.0.0/24' });
    listReply = [TUNNEL];
    await tunnel.create();
    const post = calls.find(c => c[0] === 'POST');
    assert.deepStrictEqual(post, ['POST', '/api/endpoint/server-tunnel', { name: 'Website', endpoint: 'web.example.org', subnet: '10.66.0.0/24', port: 51820 }]);
    const page = slot.innerHTML;
    assert.ok(page.includes(E('server_tunnel.keys_once')));
    for (const text of [ANSWER.server_commands, ANSWER.omnia_commands, ANSWER.server_config, ANSWER.omnia_config]) assert.ok(page.includes(escapeHTML(text)), text);
    assert.ok(page.includes(E('server_tunnel.step_server_note', { port: 51820 })) && page.includes(E('server_tunnel.step_omnia_note', { iface: 'wg-omnia-4' })));
    assert.ok(page.includes(E('server_tunnel.next.agent', { url: 'http://10.66.0.1:8000' })) && page.includes('href="http://10.66.0.1:8000/"'));
    assert.ok(page.includes(E('server_tunnel.next.ssh', { server: '10.66.0.2', omnia: '10.66.0.1' })));
    assert.ok(page.includes('data-on-click="Omnia.endpoint.connect.copy" data-args="[&quot;server-tunnel-server-cmd&quot;]"'));
    assert.ok(!page.includes(EVIL), 'server values escaped');
    assert.ok(!page.includes('<form'), 'the form is replaced while the keys are shown');

    // ---- 4. "Done" drops the private keys; the list keeps public data only
    tunnel.done();
    assert.strictEqual(tunnel.state.created, null);
    assert.ok(!slot.innerHTML.includes(PRIV_S) && !slot.innerHTML.includes(PRIV_O), 'no private key after Done');
    assert.ok(slot.innerHTML.includes(escapeHTML(TUNNEL.omnia_public_key)) && slot.innerHTML.includes('web.example.org:51820'));
    assert.ok(slot.innerHTML.includes(E('server_tunnel.list.addresses_value', { omnia: '10.66.0.1', server: '10.66.0.2', subnet: '10.66.0.0/24' })));

    // ---- 5. leaving the page and coming back never shows the keys again
    await tunnel.create();
    assert.ok(slot.innerHTML.includes(PRIV_S));
    await tunnel.mount(slot);
    assert.strictEqual(tunnel.state.created, null);
    assert.ok(!slot.innerHTML.includes(PRIV_S) && !slot.innerHTML.includes(PRIV_O));

    // ---- 6. server errors map to their texts, an unknown one to the generic text
    // the subnet examples are filled in by the page, the texts carry no private address
    for (const [code, key, params] of [['subnet_in_use', 'server_tunnel.error.subnet_in_use', { example: '10.66.1.0/24' }], ['invalid_subnet', 'server_tunnel.error.invalid_subnet', { example: '10.66.0.0/24' }], ['invalid_endpoint', 'server_tunnel.error.invalid_endpoint'], ['boom', 'server_tunnel.error.generic']]) {
        postReply = Object.assign(new Error(code), { detail: code, status: 400 });
        await tunnel.create();
        assert.ok(slot.innerHTML.includes(E(key, params)), code);
        assert.ok(!slot.innerHTML.includes('{example}'), code + ': example filled in');
        assert.strictEqual(tunnel.state.created, null);
    }
    postReply = ANSWER;

    // ---- 7. tunnel URL: only an IPv4 address and a plain port reach the link
    assert.strictEqual(tunnel.tunnelUrl('10.66.0.1'), 'http://10.66.0.1:8000');
    assert.strictEqual(tunnel.tunnelUrl('10.66.0.1"><x'), '');
    win.location = { protocol: 'https:', port: '' };
    assert.strictEqual(tunnel.tunnelUrl('10.66.0.1'), 'https://10.66.0.1');
    win.location = { protocol: 'javascript:', port: '' };
    assert.strictEqual(tunnel.tunnelUrl('10.66.0.1'), '');

    // ---- 8. removal asks first, then deletes and reloads
    confirmReply = false;
    await tunnel.remove(4);
    assert.ok(!calls.some(c => c[0] === 'DELETE'), 'nothing removed without a yes');
    confirmReply = true;
    await tunnel.remove('4');
    assert.deepStrictEqual(calls.filter(c => c[0] === 'DELETE'), [['DELETE', '/api/endpoint/server-tunnel/4']]);
    assert.ok(toasts.some(([m]) => m === t('server_tunnel.removed')));

    // ---- 9. mounted from the Endpoint page, loaded after "Connect a PC or server"
    assert.ok(read('frontend/js/views/endpoint_view.js').includes("Omnia.endpoint.tunnel.mount(content.querySelector('#endpoint-tunnel-slot'))"));
    const app = read('frontend/app.js');
    assert.ok(app.indexOf("'js/views/server_tunnel.js'") > app.indexOf("'js/views/endpoint_connect.js'"));

    console.log('server tunnel UI: ok');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
