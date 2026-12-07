// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Shield UI (frontend/js/views/shield_*.js, session 12): the allowed sources are checked before
// they reach the server (one IPv4 or IPv4/CIDR each, /0 refused), device names and rule text are
// escaped, the states are honest ("recorded only" never reads as applied, nothing claims "protected")
// and "Apply on this server" exists only when the server says it is available, after a confirm.
//
//   node backend/tests/test_shield_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');

new Function('window', read('frontend/js/core.js').match(/window\.escapeHTML = function[\s\S]*?\n\};/)[0])(global);

const localeHost = {};
new Function('window', read('frontend/js/locales/en.js'))(localeHost);
const EN = localeHost.omniaLocales.en;
global.t = (key, params = {}) => {
    if (!(key in EN)) return key;
    return EN[key].replace(/\{(\w+)\}/g, (m, name) => (name in params ? String(params[name]) : m));
};

let confirmAnswer = false;
let confirmCalls = 0;
const posts = [];
const windowMock = {
    currentLang: 'en',
    canDo: () => true,
    showConfirmDialog: async () => { confirmCalls += 1; return confirmAnswer; },
};
global.window = windowMock;
global.Omnia = {
    pager: { render: () => '' },
    api: {
        get: async () => [],
        post: async (url, body) => { posts.push([url, body]); return { id: 5, state: 'recorded_only', enforcement: 'recorded_only' }; },
    },
};
const slot = { innerHTML: '', querySelector: () => null };

for (const file of ['shield_view.js', 'shield_lists.js', 'shield_proposal.js', 'shield_packs.js']) {
    new Function('window', read(`frontend/js/views/${file}`))(windowMock);
}
const { view, lists, proposal } = Omnia.shield;

async function main() {
    console.log('--- TEST 1: allowed sources: only IPv4 or IPv4/CIDR, /0 and junk refused ---');
    const ok = proposal.parseSources('192.168.1.10, 10.0.0.0/24\n172.16.0.1;192.168.1.10');
    assert.deepStrictEqual(ok.sources, ['192.168.1.10', '10.0.0.0/24', '172.16.0.1']);
    assert.deepStrictEqual(ok.invalid, []);
    for (const bad of ['0.0.0.0/0', '256.1.1.1', '10.0.0.01', '10.0.0.0/33', 'host.example', '10.0.0.1/24/1', '$(reboot)', '::1', '10.0.0.1;rm']) {
        const parsed = proposal.parseSources(bad);
        assert(parsed.invalid.length > 0 && !parsed.sources.includes(bad), `${bad} must be refused`);
    }
    const many = Array.from({ length: 33 }, (_, i) => `10.0.0.${i + 1}`).join(',');
    assert(proposal.parseSources(many).tooMany);
    console.log('✔ Test 1 PASSED');

    console.log('--- TEST 2: expiry 1..90 days, sources required for restrict_port ---');
    assert.strictEqual(proposal.parseDays('14'), 14);
    for (const bad of ['0', '91', '1.5', '', 'x']) assert.strictEqual(proposal.parseDays(bad), null);
    const c = { asset_kind: 'agent', asset_id: 3, cve: 'CVE-2017-0144', measures: [{ id: 'smb', kind: 'restrict_port', ports: [['tcp', 445]] }] };
    proposal.mount(slot, c, null);
    assert(proposal.buildBody(c.measures[0], '', '14').error, 'restrict_port without sources is refused');
    assert(proposal.buildBody(c.measures[0], '0.0.0.0/0', '14').error);
    const built = proposal.buildBody(c.measures[0], '192.168.1.0/24', '30');
    assert.deepStrictEqual(built.body, { asset_kind: 'agent', asset_id: 3, cve: 'CVE-2017-0144', measure_id: 'smb', allowed_sources: ['192.168.1.0/24'], expires_days: 30 });
    const block = proposal.buildBody({ id: 'telnet', kind: 'BlockPort' }, 'whatever', '14');
    assert.deepStrictEqual(block.body.allowed_sources, [], 'block_port sends no sources');
    console.log('✔ Test 2 PASSED');

    console.log('--- TEST 3: device names, CVE and rule text are escaped ---');
    const evil = { asset_kind: 'snmp', asset_id: 1, name: '<img src=x onerror=alert(1)>', ip: '10.0.0.9', cve: '"><script>x</script>', kev: true, reachable: true, cvss: 9.8,
        measures: [{ id: 'm', kind: 'restrict_port', ports: [['tcp', 445], ['tcp', 'x'], ['udp', 70000]], text_key: 'shield.catalogue.<b>' }] };
    proposal.mount(slot, evil, null);
    assert(!slot.innerHTML.includes('<img') && !slot.innerHTML.includes('<script'), 'proposal panel escapes device data');
    assert.strictEqual(view.portsText(evil.measures[0]), '445/tcp', 'only valid port numbers are shown');
    const packs = proposal.packsOf({ rule_packs: {
        iptables_forward: 'iptables -I FORWARD -d 10.0.0.9 -p tcp --dport 445 -j DROP\n# remove:\n# iptables -D FORWARD -d 10.0.0.9 -p tcp --dport 445 -j DROP',
        windows_powershell: '<b>x</b>', unknown: 3,
        generic: { action: 'restrict', target: '10.0.0.9', ports: [['tcp', 445], ['tcp', 'x']], allowed_sources: ['192.168.1.0/24'] } } });
    assert.deepStrictEqual(packs.map(p => p.label), [EN['shield.pack.iptables_forward'], EN['shield.pack.windows'], EN['shield.pack.generic']]);
    assert.strictEqual(packs[0].rules, 'iptables -I FORWARD -d 10.0.0.9 -p tcp --dport 445 -j DROP', 'removal commands are not part of the rules to copy');
    assert.strictEqual(packs[0].removal, 'iptables -D FORWARD -d 10.0.0.9 -p tcp --dport 445 -j DROP', 'removal commands shown apart, uncommented');
    assert(packs[2].rules.includes('192.168.1.0/24') && packs[2].rules.includes('445/tcp') && !packs[2].rules.includes('x/'), 'generic pack worded from valid values');
    assert(Omnia.shield.packs.genericText({ action: 'block', target: '10.0.0.9', ports: [['udp', 161]], allowed_sources: [] }).includes('161/udp'));
    const rendered = Omnia.shield.packs.render(packs);
    assert(!rendered.includes('<b>x') && rendered.includes(EN['shield.pack.removal']), 'packs escaped, removal shown');
    console.log('✔ Test 3 PASSED');

    console.log('--- TEST 4: honest states ---');
    const recorded = lists.stateBadge({ state: 'recorded_only' });
    assert(recorded.includes(EN['shield.state.recorded_only']) && !recorded.includes(EN['shield.state.applied']));
    assert(lists.stateBadge({ state: 'copied' }).includes(EN['shield.check.not_verified']), 'copied is not verified until a re-check');
    assert(lists.stateBadge({ state: 'applied', check: 'still_reachable', verified_at: 1 }).includes(EN['shield.check.still_reachable']), 'still reachable wins over an old verification');
    for (const s of ['proposed', 'copied', 'applied', 'recorded_only', 'removed']) {
        const text = lists.stateBadge({ state: s, verified_at: 1700000000 }).toLowerCase();
        assert(!/\bprotected\b/.test(text.replace(/not protected/g, '')), `${s} must never claim "protected"`);
    }
    assert.strictEqual(proposal.applyOutcome({ enforcement: 'recorded_only' }).outcome.ok, false);
    assert.strictEqual(proposal.applyOutcome({ enforcement: 'recorded_only' }).outcome.text, EN['shield.outcome.recorded_only']);
    assert.strictEqual(proposal.applyOutcome({ protection: { state: 'applied', enforcement: 'firewall' }, enforcement: 'firewall' }).outcome.ok, true);
    assert.strictEqual(proposal.applyOutcome({ protection: { state: 'recorded_only', enforcement: 'recorded_only' }, enforcement: 'recorded_only' }).outcome.ok, false);
    // "verified" is shown by where the rules are: a verified recorded-only rule still says it does not block
    const verifiedRecorded = lists.stateBadge({ state: 'verified', enforcement: 'recorded_only', verified_at: 1700000000 });
    assert(verifiedRecorded.includes(EN['shield.state.recorded_only']) && verifiedRecorded.includes('Verified on'));
    assert(lists.stateBadge({ state: 'verified', enforcement: 'copy', verified_at: 1700000000 }).includes(EN['shield.state.copied']));
    assert(!lists.stateBadge({ state: 'proposed' }).includes(EN['shield.check.not_verified']), 'a proposal has nothing to verify');
    const joined = lists.withChecks([{ id: 1 }, { id: 2 }], [{ protection_id: 1, result: 'still_reachable' }]);
    assert.deepStrictEqual(joined.map(p => p.check), ['still_reachable', '']);
    // the meaning for the traffic is written in the row, not only in a tooltip
    assert(lists.stateNote({ state: 'recorded_only' }).includes(EN['shield.note.recorded_only']));
    assert(lists.stateNote({ state: 'verified', enforcement: 'copy' }).includes(EN['shield.note.copied']));
    assert(lists.stateNote({ state: 'applied', enforcement: 'firewall', host_chain: 'FORWARD' }).includes(EN['shield.note.forward']));
    assert.strictEqual(lists.stateNote({ state: 'applied', enforcement: 'firewall', host_chain: 'INPUT' }), '');
    assert.strictEqual(proposal.serverError({ body: { code: 'protection_exists' } }, 'shield.action_failed'), EN['shield.error.protection_exists']);
    assert.strictEqual(proposal.serverError({ body: { code: 'omnia_port', detail: 'x' } }, 'shield.action_failed'), EN['shield.error.omnia_port']);
    for (const code of ['confirm_required', 'invalid_request', 'invalid_source', 'sources_required', 'finding_not_found', 'measure_not_found', 'protection_exists', 'device_ip_unknown', 'invalid_measure', 'wrong_state', 'no_rules', 'omnia_port', 'expiry_out_of_range', 'already_removed', 'bad_json', 'storage']) {
        assert(EN[`shield.error.${code}`], `error text for ${code}`);
    }
    assert.strictEqual(proposal.serverError({ body: { code: 'odd' } }, 'shield.action_failed'), 'The server refused: odd');
    console.log('✔ Test 4 PASSED');

    console.log('--- TEST 5: "Apply on this server" only when available, only after confirm ---');
    proposal.mount(slot, c, null);
    await proposal.apply();
    assert.strictEqual(confirmCalls, 0, 'no proposal yet: nothing to apply');
    // a proposal the server says cannot be applied here: no button
    const noApply = { asset_kind: 'agent', asset_id: 4, cve: 'CVE-1', measures: c.measures };
    proposal.mount(slot, noApply, null);
    slot.querySelector = id => (id === '#sh-p-sources' ? { value: '10.0.0.1' } : id === '#sh-p-days' ? { value: '14' } : null);
    Omnia.api.post = async (url, body) => { posts.push([url, body]); return { status: 'success', protection: { id: 9, state: 'proposed', rule_packs: { generic: { action: 'restrict', target: '10.0.0.4', ports: [['tcp', 445]], allowed_sources: ['10.0.0.1'] } } }, apply: { available: false, reason: 'no_rules' } }; };
    await proposal.submit();
    assert(!slot.innerHTML.includes(EN['shield.apply.button']), 'no apply button when the server says unavailable');
    await proposal.apply();
    assert.strictEqual(confirmCalls, 0);
    // available: the button shows, a refused confirm sends nothing
    const yesApply = { asset_kind: 'agent', asset_id: 5, cve: 'CVE-2', measures: c.measures };
    proposal.mount(slot, yesApply, null);
    Omnia.api.post = async (url, body) => { posts.push([url, body]); return url.endsWith('/apply')
        ? { status: 'success', protection: { id: 10, state: 'applied', enforcement: 'firewall' }, enforcement: 'firewall', traffic_filtered: true }
        : { status: 'success', protection: { id: 10, state: 'proposed', enforcement: 'none' }, apply: { available: true, firewall_available: true, chain: 'INPUT' } }; };
    await proposal.submit();
    assert(slot.innerHTML.includes(EN['shield.apply.button']));
    posts.length = 0;
    confirmAnswer = false;
    await proposal.apply();
    assert.strictEqual(confirmCalls, 1);
    assert.strictEqual(posts.length, 0, 'refused confirm: nothing sent');
    confirmAnswer = true;
    await proposal.apply();
    assert.deepStrictEqual(posts.map(p => p[0]), ['/api/shield/protections/10/apply']);
    assert(slot.innerHTML.includes(escapeHTML(EN['shield.outcome.applied'])));
    // without the firewall permission the button says beforehand that nothing will be blocked
    const recordOnly = { asset_kind: 'agent', asset_id: 6, cve: 'CVE-3', measures: c.measures };
    proposal.mount(slot, recordOnly, null);
    Omnia.api.post = async () => ({ protection: { id: 11, state: 'proposed' }, apply: { available: true, firewall_available: false, chain: 'FORWARD' } });
    await proposal.submit();
    assert(slot.innerHTML.includes(escapeHTML(EN['shield.apply.will_record_only'])) && slot.innerHTML.includes(escapeHTML(EN['shield.apply.forward_only'])));
    // an existing protection opened from the list: no fresh form, apply availability not guessed
    proposal.mount(slot, recordOnly, null, { id: 11, state: 'copied', enforcement: 'copy', rule_packs: {} });
    assert(!slot.innerHTML.includes(EN['shield.apply.button']) && !slot.innerHTML.includes(EN['shield.proposal.generate']));
    console.log('✔ Test 5 PASSED');

    console.log('--- TEST 6: attempts panel (C\'s GET /api/shield/attempts) ---');
    Omnia.api.get = async url => (url.startsWith('/api/shield/attempts?limit=')
        ? { attempts: [{ id: 1, source_ip: '<b>1.2.3.4</b>', target_ip: '10.0.0.9', proto: 'tcp', port: 445, cve: 'CVE-2017-0144', kev: true, protected: true, via: 'flow', count: 3, last_seen: 1700000000 }], enabled: false, watching: null, dropped: null }
        : { protections: [] });
    await lists.load();
    const attemptsSlot = { innerHTML: '' };
    lists.mountAttempts(attemptsSlot);
    assert(!attemptsSlot.innerHTML.includes('<b>1.2.3.4'), 'attempt source escaped');
    assert(attemptsSlot.innerHTML.includes(EN['shield.attempts.protected']) && attemptsSlot.innerHTML.includes(EN['server_msg.shield.via_flow']));
    assert(attemptsSlot.innerHTML.includes('445/tcp') && attemptsSlot.innerHTML.includes('×3'));
    assert(attemptsSlot.innerHTML.includes(EN['shield.attempts.watch_off']), 'a switched-off watch is said, not hidden');
    console.log('✔ Test 6 PASSED');

    console.log('All Omnia Shield UI tests passed');
}

main().catch(err => { console.error(err); process.exit(1); });
