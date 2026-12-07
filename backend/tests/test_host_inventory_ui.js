// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19f, part D: the server inventory pages (frontend/js/views/host_inventory_*.js,
// ssh_hosts.js, ssh_host_form.js) driven with the /api/host-inventory/ routes of parts A and C
// mocked, plus the agent detail link and the vulnerability view. Checks: the SSH list with state,
// last collection and pinned key; the secret field (never type="password"); Omnia's public key
// with copy; test connection, fingerprint and Accept with a confirmation; the changed-key
// warning; collect now; remove; the schedule; the inventory list per role; the detail with its
// six tabs (session 20a-net: "to fix"), each opening inside its section (the whole page is re-assembled and its tags must
// nest, so a pane rendered outside its container fails); search and pages; "not visible" for a
// hidden process; KEV first and the "possible false positive" badge; escaping of hostile values.
// Session 20a-ssh: the preparation panel (fingerprint of Omnia's key, the "address the server sees
// Omnia from" field that the line and the block per family follow live, saved as default or per
// server), a hint per failure of "Test connection", the two explicit authentication choices.
//
//   node backend/tests/test_host_inventory_ui.js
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

const EVIL = '<img src=x onerror=alert(1)>';
console.debug = () => {}; // the modules log refused requests

// ---- a tiny DOM: an element's innerHTML holds its own markup; an element with an id in that
// markup becomes a child the first time it is asked for, and is dropped when the markup changes.
const VOID = new Set(['input', 'br', 'img', 'hr', 'meta', 'link', 'col', 'source', 'wbr']);
class El {
    constructor(id, tag, attrs) {
        this.id = id;
        this.tag = tag || 'div';
        this._html = '';
        this.kids = new Map();
        const attr = name => { const m = new RegExp(`\\s${name}="([^"]*)"`).exec(attrs || ''); return m ? m[1].replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&amp;/g, '&') : null; };
        this.value = attr('value') || '';
        this.checked = /\schecked\b/.test(attrs || '');
        this.hidden = /\shidden\b/.test(attrs || '');
        this.disabled = /\sdisabled\b/.test(attrs || '');
        this.attrs = attrs || '';
        this.textContent = '';
    }
    get innerHTML() { return this._html; }
    set innerHTML(v) { this._html = String(v); this.kids.clear(); }
    querySelector(selector) { const m = /^#([\w-]+)$/.exec(selector); return m ? find(this, m[1]) : null; }
    scrollIntoView() {}
    focus() { focused = this.id; }
    select() {}
}
let focused = null;
function find(el, id) {
    if (el.kids.has(id)) return el.kids.get(id);
    const m = new RegExp(`<([a-z]+)([^>]*\\sid="${id}"[^>]*)>`).exec(el._html);
    if (m) {
        const kid = new El(id, m[1], m[2]);
        if (m[1] === 'select') {
            const rest = el._html.slice(m.index);
            const body = rest.slice(0, rest.indexOf('</select>'));
            const chosen = /<option value="([^"]*)"[^>]*selected/.exec(body) || /<option value="([^"]*)"/.exec(body);
            kid.value = chosen ? chosen[1] : '';
        }
        el.kids.set(id, kid);
        return kid;
    }
    for (const kid of el.kids.values()) {
        const found = find(kid, id);
        if (found) return found;
    }
    return null;
}
/// The whole markup under an element, with every child's markup put back inside its tag.
function full(el) {
    let html = el._html;
    for (const [id, kid] of el.kids) {
        if (VOID.has(kid.tag)) continue;
        html = html.replace(new RegExp(`(<[a-z]+[^>]*\\sid="${id}"[^>]*>)`), (all) => all + full(kid));
    }
    return html;
}
/// Walks the tags: fails on a closing tag that does not match; returns the ancestors of each id.
function nesting(html) {
    const stack = [];
    const ancestors = {};
    for (const m of html.matchAll(/<(\/?)([a-zA-Z][\w-]*)([^>]*)>/g)) {
        const [, closing, tag, attrs] = m;
        const name = tag.toLowerCase();
        const id = (/\sid="([^"]+)"/.exec(attrs) || [])[1];
        if (id && !closing) ancestors[id] = stack.map(s => s.id || s.cls);
        if (VOID.has(name)) continue;
        if (closing) {
            const top = stack.pop();
            assert.ok(top && top.tag === name, `</${name}> closes <${top ? top.tag : 'nothing'}> near: ${html.slice(Math.max(0, m.index - 80), m.index + 20)}`);
            continue;
        }
        const cls = (/\sclass="([^"]+)"/.exec(attrs) || [])[1] || '';
        stack.push({ tag: name, id, cls });
    }
    assert.strictEqual(stack.length, 0, 'every tag is closed: ' + stack.map(s => s.tag).join(','));
    return ancestors;
}
const inside = (html, id, ...containers) => {
    const chain = nesting(html)[id];
    assert.ok(chain, `#${id} is on the page`);
    for (const c of containers) assert.ok(chain.includes(c), `#${id} is inside ${c} (ancestors: ${chain.join(' > ')})`);
};

const content = new El('content');
global.document = { getElementById: id => find(content, id) || find(agentRoot, id) };
const agentRoot = new El('agent-root');

const toasts = [];
const confirms = [];
let confirmAnswer = true;
let role = 'admin';
const LEVELS = { read: 0, operational: 1, management: 2, admin: 3 };
const clipboard = [];
const windowMock = {
    currentLang: 'en',
    canDo: level => LEVELS[role] >= LEVELS[level],
    showToast: (message, type) => toasts.push([message, type]),
    showConfirmDialog: async opts => { confirms.push(opts); return confirmAnswer; },
};
global.window = windowMock;
// Node has its own read-only navigator: replace it
Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: async text => { clipboard.push(text); } } }, configurable: true });
global.Omnia = { api: {} };
windowMock.Omnia = global.Omnia;

// ---- the mocked routes of parts A and C ----
const BIG = 'A'.repeat(68);
const sshHosts = () => [
    { id: 1, name: EVIL, address: '10.0.0.5', port: 22, username: 'omnia', auth: 'key', password_set: false, enabled: true,
        host_key_sha256: 'SHA256:pinned1', pending_host_key_sha256: null, last_collected_at: '2026-11-10T10:00:00Z', last_error: null, from_address: '10.9.0.1' },
    { id: 2, name: 'db', address: 'db.lan', port: 2222, username: 'inv', auth: 'password', password_set: true, enabled: true,
        host_key_sha256: 'SHA256:old2', pending_host_key_sha256: 'SHA256:new2' + EVIL, last_collected_at: '2026-11-09T10:00:00Z', last_error: 'host_key_changed' },
    { id: 3, name: 'fresh', address: '10.0.0.7', port: 22, username: 'omnia', auth: 'key', enabled: false,
        host_key_sha256: null, pending_host_key_sha256: null, last_collected_at: null, last_error: null },
];
const packages = page => Array.from({ length: page === 3 ? 50 : 100 }, (_, i) => ({ name: i === 0 ? EVIL : `pkg${page}-${i}`, version: '1:2.3-4' + (i === 0 ? EVIL : ''), kind: 'dpkg' }));
const detailFor = (kind, page, q) => ({
    kind, id: kind === 'agent' ? 7 : 1, name: kind === 'agent' ? 'srv7' : EVIL,
    meta: { hostname: 'web-' + EVIL, os_id: 'debian', os_name: 'Debian GNU/Linux', os_version: '12', collected_at: '2026-11-10T10:00:00Z',
        packages_truncated: 0, ports_truncated: 1, connections_truncated: 0, updates_truncated: 0, last_error: null },
    packages: q ? { items: [], total: 0, page: 1, per_page: 100 } : { items: packages(page), total: 250, page, per_page: 100 },
    ports: [
        { proto: 'tcp', addr: '0.0.0.0', port: 22, process: 'sshd', pid: 812 },
        { proto: 'tcp6', addr: '::', port: 443, process: null, pid: null },
        { proto: 'udp', addr: '*', port: 53, process: EVIL, pid: 5 },
    ],
    connections: [{ proto: 'tcp6', local_addr: '2001:db8::1', local_port: 22, remote_addr: '2001:db8::99', remote_port: 51000, state: 'ESTAB', process: null, pid: null }],
    security_updates: [{ package: 'openssl', installed: '3.0.11-1~deb12u1', available: '3.0.11-1~deb12u2', origin: 'Debian-Security' + EVIL },
        { package: 'busybox', installed: '1.36.1-r15', available: '1.36.1-r16', origin: 'alpine-any-update' }],
    findings: [
        { cve_id: 'CVE-2024-0001', product: 'openssh', version: '9.2p1', severity: 'MEDIUM', cvss: 5.3, kev: false, fixed: '', summary: EVIL, distro_may_have_patched: true },
        { cve_id: 'CVE-2023-9999', product: 'sudo', version: '1.9.13', severity: 'HIGH', cvss: 7.8, kev: true, fixed: '1.9.15', summary: 'x', distro_may_have_patched: false },
    ],
    // session 20a-net: the shape of server_checks::report_json
    server_checks: kind === 'agent' ? null : {
        to_fix: [
            { check: 'ssh_password_authentication', severity: 'high', subject: 'PasswordAuthentication yes', fix: "sudo sed -i '1i PasswordAuthentication no' /etc/ssh/sshd_config" },
            { check: 'exposed_port', severity: 'high', subject: '3306/tcp 0.0.0.0 (' + EVIL + ')', fix: 'sudo ufw deny 3306/tcp' },
            { check: 'auto_updates', severity: 'evil', subject: '', fix: '' },
        ],
        not_checked: ['intrusion_ban', 'unknown<b>'],
    },
});
// the server builds the line and the blocks; the mock marks each block with a hostile comment
const lineFor = from => `restrict,from="${from}" ssh-ed25519 ${BIG} omnia`;
const blockFor = (family, from) => `# ${family} ${EVIL}\nprintf '%s\\n' '${lineFor(from)}' > "$H/.ssh/authorized_keys"\n`;
const keyFor = from => ({
    public_key: `ssh-ed25519 ${BIG} omnia`, fingerprint: 'SHA256:own' + EVIL, omnia_ip: '192.168.1.10', default_from: null, from,
    account: 'omnia-inventory', authorized_keys_line: lineFor(from),
    prepare: { debian: blockFor('debian', from), rhel: blockFor('rhel', from), alpine: blockFor('alpine', from) },
});
const requests = [];
let nextAnswer = null;
const answer = (ok, status, data) => ({ ok, status, data });
function route(method, url, body) {
    requests.push({ method, url, body });
    if (nextAnswer) { const a = nextAnswer; nextAnswer = null; return a; }
    if (method === 'GET' && url === '/api/host-inventory/ssh-hosts') return answer(true, 200, { hosts: sshHosts(), settings: { enabled: true, interval_minutes: 360, env_enabled: true } });
    if (method === 'GET' && url === '/api/host-inventory/ssh-key') return answer(true, 200, keyFor('192.168.1.10'));
    const keyQuery = /^\/api\/host-inventory\/ssh-key\?(.*)$/.exec(url);
    if (method === 'GET' && keyQuery) {
        const from = new URLSearchParams(keyQuery[1]).get('from') || '';
        return /^[0-9a-f.:/,]+$/i.test(from) ? answer(true, 200, keyFor(from)) : answer(false, 400, { detail: 'invalid_from', code: 'invalid_from', error: 'invalid_from' });
    }
    if (method === 'POST' && url === '/api/host-inventory/ssh-hosts/3/test') return answer(true, 200, { ok: false, fingerprint: 'SHA256:fresh3', key_state: 'unknown', error: 'host_key_unknown' });
    if (method === 'POST' && url === '/api/host-inventory/ssh-hosts/1/test') return answer(true, 200, { ok: true, fingerprint: 'SHA256:pinned1', key_state: 'pinned' });
    if (method === 'POST' && /\/accept-key$/.test(url)) return answer(true, 200, { status: 'ok' });
    if (method === 'POST' && /\/collect$/.test(url)) return answer(true, 202, { status: 'started' });
    if (method === 'POST' && url === '/api/host-inventory/ssh-hosts') return answer(true, 200, { id: 4 });
    if (method === 'PUT' && /^\/api\/host-inventory\/ssh-hosts\/\d+$/.test(url)) return answer(true, 200, { status: 'ok' });
    if (method === 'DELETE' && /^\/api\/host-inventory\/ssh-hosts\/\d+$/.test(url)) return answer(true, 200, { status: 'ok' });
    if (method === 'PUT' && url === '/api/host-inventory/ssh-settings') return answer(true, 200, body);
    if (method === 'GET' && url === '/api/host-inventory/hosts') {
        return answer(true, 200, { hosts: [
            { kind: 'ssh', id: 1, name: EVIL, os_name: 'Debian GNU/Linux', os_id: 'debian', os_version: '12', collected_at: '2026-11-10T10:00:00Z', last_error: null,
                packages: 250, ports: 3, connections: 1, security_updates: 1, findings: 2, kev: 1, critical: 0, possible_false_positives: 1,
                address: '10.0.0.5', port: 22, enabled: true, last_collected_at: '2026-11-10T10:00:00Z' },
            { kind: 'agent', id: 7, name: 'srv7', os_name: null, os_id: 'rocky', os_version: '9.4', collected_at: '2026-11-10T09:00:00Z', last_error: 'timeout',
                packages: 400, ports: 5, connections: 9, security_updates: 0, findings: 0, kev: 0, critical: 0, possible_false_positives: 0,
                os: 'linux', last_seen: 1762768800, revoked: true },
            { kind: 'agent', id: 8, name: 'win8', os_name: null, os_id: null, os_version: null, collected_at: null, last_error: null,
                packages: 0, ports: 2, connections: 0, security_updates: 0, findings: 0, kev: 0, critical: 0, possible_false_positives: 0,
                os: 'windows', last_seen: null, revoked: false },
        ], total: 3 });
    }
    let m = /^\/api\/host-inventory\/hosts\/(ssh|agent)\/(\d+)\?(.*)$/.exec(url);
    if (method === 'GET' && m) {
        const q = new URLSearchParams(m[3]);
        return answer(true, 200, detailFor(m[1], Number(q.get('page')), q.get('q')));
    }
    if (method === 'GET' && url === '/api/endpoint/agents/7/inventory') return answer(true, 200, { inventory: { os: { name: 'Rocky Linux', version: '9.4' }, hardware: {} } });
    if (method === 'GET' && url.startsWith('/api/endpoint/agents/7/')) return answer(true, 200, {});
    if (method === 'GET' && url === '/api/vuln/status') return answer(true, 200, { enabled: true, env_enabled: true, totals: { vulnerabilities: 1, kev: 0 }, sources: [] });
    if (method === 'GET' && url === '/api/vuln/assets') {
        return answer(true, 200, { lists_downloaded: true, assets: [{ kind: 'ssh', id: 1, name: EVIL, items: 250, not_identified: 0, findings: 2, kev: 1, critical: 0, security_updates: 4, checked_at: 1762768800 }] });
    }
    if (method === 'GET' && url === '/api/vuln/assets/ssh/1') return answer(true, 200, { findings: detailFor('ssh', 1).findings, not_identified: [] });
    return answer(false, 404, { detail: 'not found' });
}
const call = (method, url, body, opts = {}) => {
    const res = route(method, url, body);
    if (opts.withStatus) return Promise.resolve(res);
    if (!res.ok) {
        const err = new Error('HTTP ' + res.status);
        Object.assign(err, { status: res.status, code: res.data.code || res.data.detail, detail: res.data.detail, body: res.data });
        return Promise.reject(err);
    }
    return Promise.resolve(res.data);
};
Omnia.api.get = (url, opts) => call('GET', url, undefined, opts);
Omnia.api.put = (url, body, opts) => call('PUT', url, body, opts);
Omnia.api.post = (url, body, opts) => call('POST', url, body, opts);
Omnia.api.delete = (url, body, opts) => call('DELETE', url, body, opts);

for (const file of ['host_inventory_api', 'host_inventory_detail', 'host_inventory_list', 'ssh_host_form', 'ssh_prepare', 'ssh_hosts',
    'endpoint_agent_detail', 'endpoint_view', 'vuln_detail', 'vuln_view']) {
    new Function('window', 'document', read(`frontend/js/views/${file}.js`))(windowMock, global.document);
}
const H = Omnia.hostInventory;
const noPassword = html => assert.ok(!/type\s*=\s*["']?password/i.test(html), 'never type="password"');
const page = () => full(content);
const last = (method, re) => requests.filter(r => r.method === method && re.test(r.url)).pop();
const settle = () => new Promise(resolve => setImmediate(resolve));

(async () => {
    assert.ok(H.api && H.ssh && H.sshForm && H.list && H.detail, 'the modules are loaded');

    // ---- roles: below Administrator and IT Manager neither the SSH accounts nor the inventory ----
    role = 'read';
    await window.renderEndpointView(content);
    await settle();
    assert.ok(!requests.some(r => r.url.startsWith('/api/host-inventory/')), 'nothing is asked for a Viewer');
    // the whole Endpoint page is Admin only: one line instead of the sections (session 4f)
    assert.ok(page().includes(E('endpoint.admin_only_page')) && !page().includes('endpoint-ssh-slot'));
    for (const level of ['operational', 'management']) {
        role = level;
        await window.renderEndpointView(content);
        await settle();
        assert.ok(!requests.some(r => r.url.startsWith('/api/host-inventory/')), 'the inventory maps weak points: Admin only, ' + level);
        assert.ok(page().includes(E('endpoint.admin_only_page')) && !page().includes(E('host_inventory.kev_count', { n: 1 })), level);
    }

    // ---- the Admin page ----
    role = 'admin';
    requests.length = 0;
    await window.renderEndpointView(content);
    await settle();
    let html = page();
    inside(html, 'ssh-inv-section', 'endpoint-ssh-slot', 'endpoint-view');
    // session 4m: the inventory list is no longer a panel of the Endpoint page (each PC or server opens its
    // own from its details); the Server page still mounts it in a slot of its own
    assert.ok(!html.includes('endpoint-inventory-slot') && !html.includes('hinv-list-section'), 'no inventory panel on the Endpoint page');
    const listRoot = new El('server-inv-list-slot');
    await H.list.mount(listRoot);
    const listPage = () => full(listRoot);
    inside(listPage(), 'hinv-list-body', 'hinv-list-section');
    assert.ok(!html.includes(EVIL) && html.includes(escapeHTML(EVIL)), 'server values are escaped');
    assert.ok(html.includes('10.0.0.5:22 · omnia · ' + E('ssh_inventory.auth.key')) && html.includes('db.lan:2222 · inv · ' + E('ssh_inventory.auth.password')));
    assert.ok(html.includes(E('ssh_inventory.state.ok')) && html.includes(E('ssh_inventory.state.never')), 'state of each server');
    assert.ok(html.includes(E('ssh_inventory.error.host_key_changed')), 'the error code in words');
    assert.ok(html.includes(new Date('2026-11-10T10:00:00Z').toLocaleString('en')), 'the last collection');
    assert.ok(html.includes('<code class="endpoint-code">SHA256:pinned1</code>') && html.includes(E('ssh_inventory.key.not_confirmed')), 'the pinned key, or not confirmed');
    assert.ok(/disabled data-on-click="Omnia\.hostInventory\.ssh\.collect" data-args="\[3\]"/.test(html.replace(/\s+/g, ' ')), 'no collection before a key is confirmed');
    // the changed key: warning, both fingerprints, Accept on the new one
    assert.ok(html.includes(E('ssh_inventory.key.changed_title')) && html.includes(E('ssh_inventory.key.changed_help')));
    assert.ok(html.includes('SHA256:old2') && html.includes(escapeHTML('SHA256:new2' + EVIL)));
    assert.ok(html.includes(`data-args="${escapeHTML(JSON.stringify([2, 'SHA256:new2' + EVIL]))}"`), 'Accept carries the new fingerprint');
    assert.ok(/id="ssh-inv-interval"[\s\S]*?<option value="360" selected>/.test(html), 'the schedule');
    noPassword(html);

    // schedule
    find(content, 'ssh-inv-enabled').checked = false;
    find(content, 'ssh-inv-interval').value = '720';
    await H.ssh.saveSettings();
    assert.deepStrictEqual(last('PUT', /ssh-settings/).body, { enabled: false, interval_minutes: 720, perf_enabled: true, perf_interval_minutes: 5 });

    // Omnia's public key with its authorized_keys line
    await H.ssh.showKey();
    html = page();
    assert.ok(html.includes(`value="restrict,from=&quot;192.168.1.10&quot; ssh-ed25519 ${BIG} omnia"`), 'the authorized_keys line, escaped');
    assert.ok(/id="ssh-inv-public-key" class="hinv-copy-value" readonly/.test(html));
    assert.ok(html.includes(E('ssh_inventory.key.restrict_note')));
    await H.ssh.copy('ssh-inv-authorized-line');
    assert.strictEqual(clipboard.pop(), `restrict,from="192.168.1.10" ssh-ed25519 ${BIG} omnia`, 'copy takes the field value');
    inside(page(), 'ssh-inv-authorized-line', 'ssh-inv-prepare', 'ssh-inv-prepare-slot', 'ssh-inv-section');

    // ---- preparing a server (20a-ssh) ----
    html = page();
    assert.ok(html.includes(`<code class="endpoint-code" id="ssh-inv-own-fingerprint">${escapeHTML('SHA256:own' + EVIL)}</code>`), 'the fingerprint of Omnia\'s key, escaped');
    assert.ok(html.includes(E('ssh_inventory.prepare.compare', { fingerprint: 'SHA256:own' + EVIL, account: 'omnia-inventory' })));
    assert.strictEqual(find(content, 'ssh-inv-from').value, '192.168.1.10', 'the field starts from the detected address');
    assert.ok(html.includes(E('ssh_inventory.from.hint', { detected: '192.168.1.10' })), 'the hint names NAT, forward, VPN, tunnel');
    assert.ok(/<pre class="hinv-prep-block" id="ssh-inv-prep-block"[^>]*>/.test(html) && html.includes(escapeHTML(blockFor('debian', '192.168.1.10'))), 'the Debian block first, escaped');
    assert.ok(!html.includes(EVIL), 'nothing from the server unescaped');
    assert.ok(html.includes(E('ssh_inventory.prepare.block_intro', { account: 'omnia-inventory' })));
    H.sshPrepare.setFamily('alpine');
    html = page();
    assert.ok(html.includes(escapeHTML(blockFor('alpine', '192.168.1.10'))) && !html.includes(escapeHTML(blockFor('debian', '192.168.1.10'))));
    assert.ok(/aria-pressed="true"\s+data-on-click="Omnia\.hostInventory\.sshPrepare\.setFamily" data-args="\[&quot;alpine&quot;\]"/.test(html), 'the chosen family is pressed');
    H.sshPrepare.setFamily('<x>');
    assert.strictEqual(H.sshPrepare.state.family, 'alpine', 'an unknown family is ignored');
    // the line and the block follow the field without re-rendering it (focus and caret stay)
    const fromField = find(content, 'ssh-inv-from');
    H.sshPrepare.fromChanged('192.168.122.1');
    await H.sshPrepare.refresh();
    assert.ok(last('GET', /^\/api\/host-inventory\/ssh-key\?from=192\.168\.122\.1$/), 'the server builds them for the typed address');
    assert.strictEqual(find(content, 'ssh-inv-from'), fromField, 'the field is not rebuilt');
    assert.strictEqual(find(content, 'ssh-inv-authorized-line').value, lineFor('192.168.122.1'));
    assert.strictEqual(find(content, 'ssh-inv-prep-block').textContent, blockFor('alpine', '192.168.122.1'), 'the block as text, never as HTML');
    await H.ssh.copy('ssh-inv-prep-block');
    assert.strictEqual(clipboard.pop(), blockFor('alpine', '192.168.122.1'), 'Copy takes the block text');
    // a refused address: its error, and nothing left to copy
    H.sshPrepare.fromChanged('10.0.0.1" ssh-rsa AAAA');
    await H.sshPrepare.refresh();
    assert.strictEqual(find(content, 'ssh-inv-from-error').textContent, t('ssh_inventory.error.invalid_from'));
    assert.strictEqual(find(content, 'ssh-inv-authorized-line').value, '');
    assert.strictEqual(find(content, 'ssh-inv-prep-block').textContent, '');
    // typing waits a moment before asking
    const asked = requests.length;
    H.sshPrepare.fromChanged('192.0.2.7');
    assert.strictEqual(requests.length, asked, 'not on every key press');
    await new Promise(resolve => setTimeout(resolve, 380));
    assert.ok(last('GET', /ssh-key\?from=192\.0\.2\.7$/) && find(content, 'ssh-inv-from-error').textContent === '', 'asked once the typing stops');
    await H.sshPrepare.saveDefault();
    assert.deepStrictEqual(last('PUT', /ssh-settings$/).body, { from: '192.0.2.7' }, 'saved as the installation default');
    assert.strictEqual(toasts.pop()[0], t('ssh_inventory.from.saved'));
    // a list refresh (a collection running) keeps the panel and what was typed
    await H.ssh.load();
    assert.strictEqual(find(content, 'ssh-inv-from'), fromField);
    // one server: its own address, saved with the server
    await H.ssh.prepare(1);
    assert.ok(last('GET', /ssh-key\?from=10\.9\.0\.1$/), 'the server\'s own address');
    html = page();
    assert.ok(html.includes(E('ssh_inventory.prepare.for_host', { name: EVIL })) && !html.includes(EVIL));
    assert.strictEqual(find(content, 'ssh-inv-from').value, '10.9.0.1');
    H.sshPrepare.fromChanged('10.9.0.0/24');
    await H.sshPrepare.saveForHost();
    const hostPut = last('PUT', /ssh-hosts\/1$/);
    assert.deepStrictEqual(hostPut.body, { name: EVIL, address: '10.0.0.5', port: 22, username: 'omnia', auth: 'key', enabled: true, from: '10.9.0.0/24' }, 'the host unchanged but its address, no password');
    assert.ok(html.includes('data-on-click="Omnia.hostInventory.ssh.prepare" data-args="[1]"'), 'Prepare on each server');
    H.sshPrepare.close();
    assert.strictEqual(H.ssh.prepareSlot().innerHTML, '', 'the panel closes');
    noPassword(page());

    // ---- "Test connection" says what failed and what to check ----
    nextAnswer = answer(true, 200, { ok: false, key_state: 'unknown', error: 'no_ssh_banner' });
    await H.ssh.test(3);
    html = page();
    assert.ok(html.includes(E('ssh_inventory.error.no_ssh_banner')) && html.includes(E('ssh_inventory.hint.no_ssh_banner')));
    nextAnswer = answer(true, 200, { ok: false, key_state: 'unknown', error: 'port_closed' });
    await H.ssh.test(3);
    assert.ok(page().includes(E('ssh_inventory.error.port_closed')) && page().includes(E('ssh_inventory.hint.port_closed')));
    nextAnswer = answer(true, 200, { ok: false, fingerprint: 'SHA256:pinned1', key_state: 'pinned', error: 'auth_refused' });
    await H.ssh.test(1);
    html = page();
    assert.ok(html.includes(E('ssh_inventory.error.auth_refused')) && html.includes(E('ssh_inventory.hint.auth_refused')), 'the refused key with its checklist');
    nextAnswer = answer(true, 200, { ok: false, fingerprint: 'SHA256:pinned1', key_state: 'pinned', error: 'account_locked_or_missing' });
    await H.ssh.test(1);
    assert.ok(page().includes(E('ssh_inventory.hint.account_locked_or_missing')));
    H.ssh.state.tests.clear();
    nextAnswer = answer(true, 200, { ok: false, fingerprint: 'SHA256:pinned1', key_state: 'pinned', error: 'timeout' });
    await H.ssh.test(1);
    assert.ok(page().includes(E('ssh_inventory.error.timeout')) && !page().includes('hinv-test-hint'), 'no hint for a code without one');
    H.ssh.state.tests.clear();
    await H.ssh.load();

    // test connection: the fingerprint and Accept (Admin), confirmed first
    await H.ssh.test(3);
    assert.ok(last('POST', /ssh-hosts\/3\/test$/));
    html = page();
    assert.ok(html.includes('SHA256:fresh3') && html.includes(E('ssh_inventory.key.state.unknown')) && html.includes(E('ssh_inventory.key.compare_help')));
    assert.ok(html.includes(`data-args="${escapeHTML(JSON.stringify([3, 'SHA256:fresh3']))}"`));
    confirmAnswer = false;
    await H.ssh.accept(3, 'SHA256:fresh3');
    assert.ok(!requests.some(r => /accept-key$/.test(r.url)), 'nothing without the confirmation');
    assert.ok(confirms.pop().message.includes('SHA256:fresh3'), 'the dialog names the fingerprint');
    confirmAnswer = true;
    await H.ssh.accept(3, 'SHA256:fresh3');
    assert.deepStrictEqual(last('POST', /ssh-hosts\/3\/accept-key$/).body, { fingerprint: 'SHA256:fresh3' }, 'the fingerprint the Admin saw is sent back');
    assert.ok(!page().includes('SHA256:fresh3'), 'the test result goes once accepted');
    await H.ssh.test(1);
    html = page();
    assert.ok(html.includes(E('ssh_inventory.test.ok')) && html.includes(E('ssh_inventory.key.state.pinned')));
    assert.ok(!html.includes('data-args="[1,&quot;SHA256:pinned1&quot;]"') && !/\[1,"SHA256:pinned1"\]/.test(html), 'no Accept for the key already pinned');

    // collect now, remove
    await H.ssh.collect(1);
    assert.ok(last('POST', /ssh-hosts\/1\/collect$/) && toasts.pop()[0] === t('ssh_inventory.collect.started'));
    confirmAnswer = false;
    await H.ssh.remove(2);
    assert.ok(!last('DELETE', /ssh-hosts\/2$/));
    confirmAnswer = true;
    await H.ssh.remove(2);
    assert.ok(last('DELETE', /ssh-hosts\/2$/) && confirms.pop().variant === 'danger');
    nextAnswer = answer(false, 400, { detail: 'x', code: 'unreachable' });
    await H.ssh.collect(1);
    assert.strictEqual(toasts.pop()[0], t('ssh_inventory.error.unreachable'), 'a refusal code in words');

    // ---- the form: secret field, key or password ----
    H.sshForm.open();
    html = page();
    inside(html, 'ssh-inv-form-password', 'ssh-inv-form-slot', 'ssh-inv-section');
    noPassword(html);
    assert.ok(/<input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="ssh-inv-form-password"/.test(html), 'the secret field');
    assert.ok(find(content, 'ssh-inv-form-password-row').hidden, 'no password field for Omnia\'s key');
    // two explicit choices, the key first and chosen; the password field only for the second
    assert.ok(html.indexOf('id="ssh-inv-form-auth-key"') < html.indexOf('id="ssh-inv-form-auth-password"'), 'the key comes first');
    assert.ok(find(content, 'ssh-inv-form-auth-key').checked && !find(content, 'ssh-inv-form-auth-password').checked);
    assert.ok(html.includes(E('ssh_inventory.auth.choice_key')) && html.includes(E('ssh_inventory.auth.choice_password')));
    assert.ok(html.includes(E('ssh_inventory.form.password_help')), 'the server account\'s password, never Omnia\'s');
    assert.strictEqual(find(content, 'ssh-inv-form-username').value, 'omnia-inventory', 'a new server suggests the prepared account');
    find(content, 'ssh-inv-form-auth-key').checked = false;
    find(content, 'ssh-inv-form-auth-password').checked = true;
    H.sshForm.authChanged();
    assert.ok(!find(content, 'ssh-inv-form-password-row').hidden, 'the field appears for the password choice');
    find(content, 'ssh-inv-form-auth-password').checked = false;
    find(content, 'ssh-inv-form-auth-key').checked = true;
    H.sshForm.authChanged();
    assert.ok(find(content, 'ssh-inv-form-password-row').hidden, 'and goes again for the key');
    find(content, 'ssh-inv-form-address').value = ' 10.0.0.9 ';
    find(content, 'ssh-inv-form-username').value = 'omnia';
    find(content, 'ssh-inv-form-password').value = 'ignored';
    await H.ssh.load(); // a list refresh keeps the open form and what was typed
    assert.strictEqual(find(content, 'ssh-inv-form-address').value, ' 10.0.0.9 ');
    await H.sshForm.save();
    assert.deepStrictEqual(last('POST', /ssh-hosts$/).body, { name: '', address: '10.0.0.9', port: 22, username: 'omnia', auth: 'key', enabled: true }, 'no password with the key');
    assert.strictEqual(H.ssh.formSlot().innerHTML, '', 'the form closes after saving');

    H.sshForm.open(H.ssh.state.hosts.find(h => h.id === 2));
    assert.strictEqual(find(content, 'ssh-inv-form-address').value, 'db.lan');
    assert.strictEqual(find(content, 'ssh-inv-form-port').value, 2222);
    assert.ok(find(content, 'ssh-inv-form-auth-password').checked && !find(content, 'ssh-inv-form-auth-key').checked);
    assert.ok(!find(content, 'ssh-inv-form-password-row').hidden, 'the password field for password login');
    assert.ok(page().includes(E('ssh_inventory.form.password_kept')));
    nextAnswer = answer(false, 409, { detail: 'duplicate', code: 'duplicate_host' });
    await H.sshForm.save();
    assert.strictEqual(find(content, 'ssh-inv-form-error').textContent, t('ssh_inventory.form.error.duplicate_host'));
    find(content, 'ssh-inv-form-password').value = 's3cret';
    await H.sshForm.save();
    const put = last('PUT', /ssh-hosts\/2$/);
    assert.strictEqual(put.body.password, 's3cret');
    assert.strictEqual(put.body.auth, 'password');
    assert.ok(!JSON.stringify(H.ssh.state).includes('s3cret'), 'the password is not kept in the page state');

    // ---- the inventory list and the detail with its tabs ----
    html = listPage();
    assert.ok(html.includes(E('host_inventory.source.ssh')) && html.includes(E('host_inventory.source.agent')));
    assert.ok(html.includes('Debian GNU/Linux 12') && html.includes('rocky 9.4'));
    assert.ok(html.includes(E('ssh_inventory.error.timeout')), 'the last error of a host');
    assert.ok(html.includes(E('host_inventory.possible_false_positives_count', { n: 1 })), 'possible false positives counted apart');
    assert.ok(html.includes('<small>10.0.0.5:22</small>') && html.includes(E('host_inventory.agent_revoked')), 'address of an SSH host, a revoked agent');
    assert.ok(html.includes(E('host_inventory.last_seen', { when: new Date(1762768800000).toLocaleString('en') })), 'last contact of an agent');
    assert.ok(html.includes('<td>windows</td>'), 'an agent without a collection shows its OS family');
    await H.list.open('ssh', 1);
    assert.ok(last('GET', /^\/api\/host-inventory\/hosts\/ssh\/1\?page=1&limit=100$/), 'the first page of 100');
    for (const tab of ['packages', 'ports', 'connections', 'updates', 'vulns', 'checks']) {
        H.detail.showTab(tab);
        html = listPage();
        // the pane is inside the detail, the detail inside the list section (Server page slot)
        inside(html, 'hinv-panel', 'hinv-detail', 'hinv-list-detail-slot', 'hinv-list-section');
        assert.ok(new RegExp(`id="hinv-tab-${tab}" aria-controls="hinv-panel"\\s+aria-selected="true"`).test(html), `${tab} is selected`);
        assert.ok(html.includes(`aria-labelledby="hinv-tab-${tab}"`));
        assert.strictEqual((html.match(/role="tab"/g) || []).length, 6, 'six tabs');
        assert.strictEqual((html.match(/aria-selected="true"/g) || []).length, 1, 'one selected');
        assert.ok(!html.includes(EVIL), `${tab}: escaped`);
        noPassword(html);
        assert.strictEqual(focused, `hinv-tab-${tab}`, 'the focus follows the tab');
    }
    H.detail.showTab('packages');
    html = listPage();
    assert.ok(html.includes(E('host_inventory.page.of', { page: 1, pages: 3 })) && html.includes(E('host_inventory.packages_total', { n: 250 })));
    assert.ok(html.includes('<code>' + escapeHTML('1:2.3-4' + EVIL) + '</code>'), 'version as written, escaped');
    assert.ok(/<span class="hinv-tab-count">250<\/span>/.test(html) && /<span class="hinv-tab-count">3<\/span>/.test(html), 'counts on the tabs');
    await H.detail.goPage(2);
    assert.ok(last('GET', /hosts\/ssh\/1\?page=2&limit=100$/) && listPage().includes(E('host_inventory.page.of', { page: 2, pages: 3 })));
    await H.detail.goPage(9);
    assert.ok(!last('GET', /page=9/), 'no page past the end');
    find(listRoot, 'hinv-search').value = '  open ssl ';
    await H.detail.search();
    assert.ok(last('GET', /hosts\/ssh\/1\?page=1&limit=100&q=open\+ssl$/), 'search from the first page');
    assert.ok(listPage().includes(E('host_inventory.empty.search')) && listPage().includes('value="open ssl"'));

    H.detail.showTab('ports');
    html = listPage();
    assert.ok(html.includes('<code>[::]</code>') && html.includes('<code>*</code>'), 'IPv6 in brackets, any address');
    assert.ok(html.includes(E('host_inventory.process_hidden')) && html.includes(E('host_inventory.process_hidden_help')), 'a hidden process is said, not guessed');
    assert.ok(html.includes('sshd <small class="endpoint-muted">(' + E('host_inventory.pid', { pid: 812 }) + ')</small>'));
    assert.ok(html.includes(E('host_inventory.truncated.ports')), 'the cut list is said');
    H.detail.showTab('connections');
    assert.ok(listPage().includes('<code>[2001:db8::1]:22</code>') && listPage().includes('<code>[2001:db8::99]:51000</code>') && listPage().includes('ESTAB'));
    H.detail.showTab('updates');
    html = listPage();
    assert.ok(html.includes(E('host_inventory.updates_help')) && html.includes('3.0.11-1~deb12u2') && html.includes(escapeHTML('Debian-Security' + EVIL)));
    assert.ok(html.includes(E('host_inventory.origin.alpine_any_update')) && !html.includes('>alpine-any-update<'), 'the Alpine origin in words');
    H.detail.showTab('vulns');
    html = listPage();
    assert.ok(html.indexOf('CVE-2023-9999') < html.indexOf('CVE-2024-0001'), 'already exploited first');
    assert.ok(html.includes(E('vuln.kev')) && html.includes('<code>1.9.15</code>') && html.includes(E('vuln.fixed_unknown')));
    assert.strictEqual((full(find(listRoot, 'hinv-list-detail-slot')).match(/class="hinv-maybe-patched"/g) || []).length, 1, 'the badge only on the flagged CVE');
    assert.ok(html.includes(E('host_inventory.maybe_patched')) && html.includes(E('host_inventory.maybe_patched_help')), 'badge and explanation');
    // session 20a-net: the "to fix" list of a public server, commands shown and never run
    H.detail.showTab('checks');
    html = listPage();
    assert.ok(/<span class="hinv-tab-count">3<\/span><\/button>\s*$/.test(html.split('</nav>')[0]), 'the count of items to fix on the last tab');
    assert.ok(html.includes(E('server_checks.intro')) && html.includes(E('server_checks.check.ssh_password_authentication')));
    assert.ok(html.includes('<code class="hinv-fix">' + escapeHTML("sudo sed -i '1i PasswordAuthentication no' /etc/ssh/sshd_config") + '</code>'), 'the exact command, escaped');
    assert.ok(html.includes('<code>' + escapeHTML('3306/tcp 0.0.0.0 (' + EVIL + ')') + '</code>') && html.includes(E('server_checks.port_help')), 'server text escaped, port advice');
    assert.ok(html.includes('vuln-sev-low') && !html.includes('vuln-sev-evil'), 'an unknown severity is shown as low');
    assert.ok(html.includes(E('server_checks.no_command')) && html.includes(E('server_checks.not_checked.intrusion_ban')) && !html.includes('unknown<b>'), 'no command known, not checked');
    assert.ok(!/data-on-click="[^"]*(run|exec)/i.test(html), 'no button runs anything');
    assert.strictEqual(H.api.serverChecks(null), null);

    // the same detail from the SSH list: one detail at a time
    H.ssh.inventory(1);
    await settle();
    html = page();
    inside(html, 'hinv-panel', 'hinv-detail', 'ssh-inv-detail-slot', 'ssh-inv-section');
    assert.strictEqual((html.match(/id="hinv-detail"/g) || []).length, 1, 'the previous detail is emptied');
    H.detail.close();
    assert.ok(!page().includes('id="hinv-detail"'));

    // ---- from the agent detail ----
    await Omnia.endpoint.agentDetail.open(agentRoot, 7, 'srv7');
    assert.ok(full(agentRoot).includes(E('endpoint.detail.server_inventory')));
    await Omnia.endpoint.agentDetail.openInventory();
    assert.ok(last('GET', /^\/api\/host-inventory\/hosts\/agent\/7\?page=1&limit=100$/), 'kind agent');
    inside(full(agentRoot), 'hinv-panel', 'hinv-detail', 'endpoint-agent-inventory-slot');
    assert.ok(full(agentRoot).includes(E('host_inventory.detail_title', { name: 'srv7' })));
    nextAnswer = answer(false, 404, { detail: 'Host not found', code: 'not_found' });
    await Omnia.endpoint.agentDetail.openInventory();
    assert.ok(full(agentRoot).includes(E('host_inventory.error.not_found')), 'an agent without a collection');
    nextAnswer = answer(false, 500, { detail: 'Storage error', code: 'storage' });
    await Omnia.endpoint.agentDetail.openInventory();
    assert.ok(full(agentRoot).includes(E('host_inventory.error.storage')), 'the refusal code in words');

    // ---- the vulnerability view ----
    const vulnRoot = new El('vuln');
    await window.renderVulnView(vulnRoot);
    html = full(vulnRoot);
    assert.ok(html.includes(E('vuln.kind.ssh')) && html.includes(E('vuln.col.security_updates')), 'SSH servers and their security updates');
    assert.ok(html.includes('<span class="vuln-updates">4</span>') && !html.includes(EVIL));
    Omnia.vuln.open('ssh', 1);
    await settle();
    html = full(vulnRoot);
    assert.ok(html.includes(E('host_inventory.maybe_patched')) && html.includes(E('host_inventory.maybe_patched_help')), 'the badge in the vulnerability detail');

    // ---- shapes kept in one place ----
    const A = H.api;
    assert.deepStrictEqual(A.sshHostBody({ name: 'a', address: 'b', port: 22, username: 'c', auth: 'key', password: 'x', enabled: true }), { name: 'a', address: 'b', port: 22, username: 'c', auth: 'key', enabled: true });
    assert.strictEqual(A.testResult({ key_state: 'weird' }).keyState, 'unknown');
    assert.strictEqual(A.errorText('rm -rf'), t('ssh_inventory.error.unknown'), 'an unknown code is never shown raw');
    assert.strictEqual(A.when(null), '—');

    // ---- texts ----
    const KEYS = Object.keys(EN).filter(k => k.startsWith('ssh_inventory.') || k.startsWith('host_inventory.'))
        .concat(['vuln.kind.ssh', 'vuln.col.security_updates', 'endpoint.detail.server_inventory']);
    assert.ok(KEYS.length > 120);
    for (const lang of Object.keys(LOCALES)) for (const key of KEYS) assert.ok(LOCALES[lang][key], `${key} in ${lang}`);
    for (const code of ['unreachable', 'auth_failed', 'host_key_unknown', 'host_key_changed', 'timeout', 'not_supported', 'output_too_large',
        'port_closed', 'no_ssh_banner', 'auth_refused', 'account_locked_or_missing', 'invalid_from']) {
        assert.ok(EN[`ssh_inventory.error.${code}`] && A.isKnownError(code), code);
    }
    for (const code of ['port_closed', 'no_ssh_banner', 'auth_refused', 'account_locked_or_missing']) {
        for (const lang of Object.keys(LOCALES)) assert.ok(LOCALES[lang][`ssh_inventory.hint.${code}`], `hint ${code} in ${lang}`);
    }
    assert.strictEqual(A.formErrorText('invalid_from'), t('ssh_inventory.error.invalid_from'), 'the address refusal in the form too');
    assert.strictEqual(LOCALES.de['host_inventory.tab.updates'], 'Sicherheitsupdates');
    assert.strictEqual(LOCALES.de['host_inventory.tab.ports'], 'Lauschende Ports');
    assert.strictEqual(LOCALES.fr['host_inventory.tab.ports'], 'Ports en écoute');
    assert.strictEqual(LOCALES.es['host_inventory.tab.ports'], 'Puertos a la escucha');
    assert.strictEqual(LOCALES.it['host_inventory.tab.ports'], 'Porte in ascolto');

    // ---- wiring and docs ----
    const app = read('frontend/app.js');
    const order = ['host_inventory_api', 'host_inventory_detail', 'host_inventory_list', 'ssh_host_form', 'ssh_prepare', 'ssh_hosts', 'endpoint_view'].map(f => app.indexOf(`'js/views/${f}.js'`));
    assert.ok(order.every(i => i > 0) && order.every((i, n) => n === 0 || i > order[n - 1]), 'app.js loads the modules, the shapes first');
    for (const doc of ['docs/SSH_INVENTORY.md', 'docs/AGENT.md', 'docs/S8_ENDPOINT.md', 'backend/deploy/THIRD_PARTY_FEEDS.md']) {
        assert.ok(/SSH_INVENTORY|server inventory|Debian Security Tracker/i.test(read(doc)), doc);
    }
    console.log('OK: SSH servers (list, key, preparation block and address field, test and accept with hints, changed key, collect, form with two auth choices), server inventory with six tabs inside their section (to fix included), agent link, vulnerability view, texts and docs');
})().catch(e => { console.error(e); process.exit(1); });
