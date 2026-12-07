// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20b-conn B: central agent configuration (frontend/js/views/agent_config_view.js) with the
// API mocked. Checks: every key exists in the five languages; the global profile renders and saves
// what the form says, an interval out of bounds is not sent; one agent shows its override, the
// manual uninstall commands of its OS (the same paths as the install scripts), the renewal and the
// uninstall buttons send the right requests; device values are escaped; a non-Admin sees nothing.
//
//   node backend/tests/test_agent_config_ui.js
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

const SRC = read('frontend/js/views/agent_config_view.js');
{
    const keys = new Set(SRC.match(/'(agent_config|endpoint)\.[a-z_.]+'/g).map(k => k.slice(1, -1)));
    assert.ok(keys.size > 40, 'keys found: ' + keys.size);
    for (const [lang, table] of Object.entries(LOCALES)) {
        for (const key of keys) assert.ok(typeof table[key] === 'string' && table[key].length > 0, `${lang} ${key}`);
    }
}

const EVIL = '"><img src=x onerror=alert(1)>';
const BOUNDS = {
    modules: ['inventory', 'posture', 'network', 'fim', 'logs', 'server_checks', 'yara_scan'],
    intervals: [
        { name: 'heartbeat_seconds', min: 30, max: 600, default: 60 },
        { name: 'scan_interval_minutes', min: 60, max: 10080, default: 360 },
        { name: 'fim_interval_minutes', min: 5, max: 1440, default: 15 },
        { name: 'software_interval_hours', min: 1, max: 168, default: 24 }
    ]
};
const GLOBAL = {
    status: 'success', global: { modules: { yara_scan: false } }, bounds: BOUNDS, serial: 5,
    effective: { modules: { inventory: true, posture: true, network: true, fim: true, logs: true, server_checks: true, yara_scan: false },
        intervals: { heartbeat_seconds: 60, scan_interval_minutes: 360, fim_interval_minutes: 15, software_interval_hours: 24 } }
};
const AGENT = {
    status: 'success', agent_id: 7, hostname: 'pc' + EVIL, os: 'windows', revoked: false,
    override: { modules: { logs: false }, intervals: { heartbeat_seconds: 120 } },
    effective: { modules: { logs: false, yara_scan: false }, intervals: { heartbeat_seconds: 120, fim_interval_minutes: 15 } },
    serial: 5, delivered_serial: 5, delivered_at: 1_763_200_000,
    renewal: { pending: true, requested_at: 1_763_200_000 }, uninstall: { requested_at: null, confirmed_at: null }
};

const calls = [];
let admin = true;
let confirmAnswer = true;
const toasts = [];
global.canDo = role => role === 'admin' && admin;
global.showToast = (message, type) => toasts.push([type, message]);
global.showConfirmDialog = async () => confirmAnswer;
global.Omnia = {
    api: {
        get: async url => {
            calls.push(['GET', url]);
            if (url === '/api/endpoint/agents/config') return GLOBAL;
            if (url === '/api/endpoint/agents/7/config') return AGENT;
            throw new Error('unexpected ' + url);
        },
        put: async (url, body) => {
            calls.push(['PUT', url, body]);
            return url.endsWith('/7/config') ? AGENT : GLOBAL;
        },
        post: async (url, body) => {
            calls.push(['POST', url, body]);
            return { status: 'success' };
        }
    }
};
new Function('window', SRC)(global);
const view = Omnia.agentConfig;

/// A slot whose form fields answer querySelector('#id').
function slot(fields = {}) {
    return { innerHTML: '', querySelector: sel => fields[sel.replace(/^#/, '')] || null };
}

(async () => {
    // ---- global profile
    const fields = {};
    BOUNDS.modules.forEach(m => { fields['agent-config-global-' + m] = { checked: m !== 'fim' }; });
    BOUNDS.intervals.forEach(i => { fields['agent-config-global-' + i.name] = { value: String(i.default) }; });
    fields['agent-config-global-heartbeat_seconds'].value = '90';
    const g = slot(fields);
    await view.mountGlobal(g);
    // session 4m: drawn inside Configurazione › Moduli, whose section gives the name: no panel or title of its own
    assert.ok(g.innerHTML.includes(escapeHTML(t('agent_config.global.intro'))) && !g.innerHTML.includes('glass-panel'));
    assert.ok(g.innerHTML.includes('id="agent-config-global-yara_scan" '), 'one checkbox per module');
    assert.ok(!/id="agent-config-global-yara_scan" checked/.test(g.innerHTML), 'the stored "off" shows unchecked');
    assert.ok(g.innerHTML.includes('min="30" max="600"'), 'the server bounds on the inputs');
    await view.saveGlobal();
    const put = calls.find(c => c[0] === 'PUT' && c[1] === '/api/endpoint/agents/config');
    assert.ok(put, 'saved');
    assert.strictEqual(put[2].modules.fim, false);
    assert.strictEqual(put[2].modules.yara_scan, true);
    assert.strictEqual(put[2].intervals.heartbeat_seconds, 90);
    calls.length = 0;
    fields['agent-config-global-heartbeat_seconds'].value = '5';
    await view.saveGlobal();
    assert.ok(!calls.some(c => c[0] === 'PUT'), 'an interval out of bounds is not sent');
    assert.ok(toasts.some(([type]) => type === 'warning'));

    // ---- one agent
    const afields = {
        'agent-config-agent-logs': { value: 'off' }, 'agent-config-agent-fim': { value: 'on' }, 'agent-config-agent-inventory': { value: '' },
        'agent-config-agent-heartbeat_seconds': { value: '' }, 'agent-config-agent-fim_interval_minutes': { value: '30' }
    };
    const a = slot(afields);
    await view.openAgent(a, 7);
    const html = a.innerHTML;
    assert.ok(!html.includes('<img'), 'the host name is escaped');
    assert.ok(html.includes(escapeHTML('pc' + EVIL)));
    assert.ok(html.includes(escapeHTML("& 'C:\\Program Files\\Omnia Agent\\omnia-agent.exe' uninstall")), 'the Windows commands for a Windows agent');
    assert.ok(html.includes(escapeHTML("reg.exe delete 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\OmniaAgent' /f")), 'the Event Log source goes too');
    assert.ok(html.includes(escapeHTML(t('agent_config.uninstall.shell_windows'))));
    assert.ok(html.includes('data-on-click="Omnia.endpoint.connect.copy"'), 'a copy button');
    assert.ok(html.includes(escapeHTML(t('agent_config.token.pending', { when: new Date(1_763_200_000 * 1000).toLocaleString() }))));
    assert.ok(/<option value="off" selected>/.test(html), 'the override shows as selected');
    assert.ok(html.includes('value="120"'), 'its own interval');
    assert.ok(html.includes('Omnia.agentConfig.uninstall"'), 'uninstall at next contact');
    calls.length = 0;
    await view.saveAgent();
    const own = calls.find(c => c[0] === 'PUT');
    assert.deepStrictEqual(own[2], { modules: { logs: false, fim: true }, intervals: { fim_interval_minutes: 30 } }, 'blank and "inherit" are left out');
    await view.renewToken();
    assert.ok(calls.some(c => c[0] === 'POST' && c[1] === '/api/endpoint/agents/7/renew-token'));
    confirmAnswer = false;
    calls.length = 0;
    await view.uninstall();
    assert.ok(!calls.some(c => c[0] === 'POST'), 'nothing without the confirmation');
    confirmAnswer = true;
    await view.uninstall();
    assert.deepStrictEqual(calls.find(c => c[0] === 'POST').slice(1), ['/api/endpoint/agents/7/uninstall', { cancel: false }]);
    AGENT.uninstall = { requested_at: 1_763_200_000, confirmed_at: null };
    await view.openAgent(a, 7);
    assert.ok(a.innerHTML.includes('Omnia.agentConfig.cancelUninstall"'), 'a pending uninstall can be withdrawn');
    calls.length = 0;
    await view.cancelUninstall();
    assert.deepStrictEqual(calls.find(c => c[0] === 'POST').slice(1), ['/api/endpoint/agents/7/uninstall', { cancel: true }]);

    // ---- the manual commands match what the install scripts put on the computer
    const sh = read('backend/src/agent_install/install.sh.tmpl');
    const ps = read('backend/src/agent_install/install.ps1.tmpl');
    for (const p of ['/usr/local/bin', '/usr/local/lib/omnia-agent', '/etc/systemd/system/omnia-agent.service', '/etc/omnia-agent', '/var/lib/omnia-agent']) {
        assert.ok(sh.includes(p) && view.UNINSTALL_COMMANDS.linux.includes(p), p);
    }
    // OpenRC (Alpine): the install script's service script and the same program and data folders
    for (const p of ['/usr/local/bin', '/usr/local/lib/omnia-agent', '/etc/init.d/omnia-agent', '/etc/omnia-agent', '/var/lib/omnia-agent', 'rc-update add omnia-agent default']) {
        assert.ok(sh.includes(p), p);
    }
    for (const p of ['rc-service omnia-agent stop', 'rc-update del omnia-agent default', '/etc/init.d/omnia-agent', '/usr/local/lib/omnia-agent', '/etc/omnia-agent', '/var/lib/omnia-agent']) {
        assert.ok(view.UNINSTALL_COMMANDS.linux_openrc.includes(p), p);
    }
    assert.ok(!/sudo|systemctl/.test(view.UNINSTALL_COMMANDS.linux_openrc), 'run as root, no systemd');
    assert.ok(ps.includes("'Program Files\\Omnia Agent'") && ps.includes("'ProgramData\\Omnia Agent'") && ps.includes('OmniaAgent'));
    assert.ok(view.UNINSTALL_COMMANDS.windows.includes('C:\\Program Files\\Omnia Agent') && view.UNINSTALL_COMMANDS.windows.includes('C:\\ProgramData\\Omnia Agent'));

    // ---- a Linux agent: the systemd and the OpenRC commands, each with its own copy button
    AGENT.os = 'linux';
    await view.openAgent(a, 7);
    assert.ok(a.innerHTML.includes(escapeHTML(t('agent_config.uninstall.shell_linux'))) && a.innerHTML.includes(escapeHTML(t('agent_config.uninstall.shell_linux_openrc'))));
    assert.ok(a.innerHTML.includes('id="agent-config-uninstall-commands"') && a.innerHTML.includes('id="agent-config-uninstall-commands-openrc"'));
    assert.ok(a.innerHTML.includes('rc-update del omnia-agent default') && a.innerHTML.includes('sudo systemctl disable --now omnia-agent'));
    AGENT.os = 'windows';

    // ---- not an Admin: nothing shown, nothing asked
    admin = false;
    calls.length = 0;
    const n = slot();
    n.innerHTML = 'old';
    await view.mountGlobal(n);
    await view.openAgent(n, 7);
    assert.strictEqual(n.innerHTML, '');
    assert.strictEqual(calls.length, 0);
    console.log('OK: agent configuration view');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
