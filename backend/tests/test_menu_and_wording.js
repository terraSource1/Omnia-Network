// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 19b, part D: the rule-based "agents" are called automations, the endpoint agent has one
// spelling per language, the left menu shows SNMP again, and "My menu" only ever hides entries.
//   - no locale holds a fixed "10/10" or "4/4"; the topbar count is a placeholder;
//   - the hub, topbar and menu texts say "Automazioni / Automatisierungen / Automations /
//     Automatisations / Automatizaciones", never "agenti";
//   - endpoint, logs, FIM, vulnerability, WinRM, inventory, cloud and compliance texts use
//     IT "agente", DE "Agent", EN/FR "agent", ES "agente", capitalised only at a sentence start;
//   - SNMP is its own menu entry and the menu keys equal MENU_KEYS of backend/src/user_menu.rs;
//   - a hidden entry is not drawn, an entry outside the user's areas stays out whatever the
//     choice, and the Settings tab offers only the entries the user may open.
//
//   node backend/tests/test_menu_and_wording.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const LANGS = ['it', 'de', 'en', 'fr', 'es'];

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LOCALES = Object.fromEntries(LANGS.map(lang => [lang, loadLocale(lang)]));

// ---------------------------------------------------------------- automations wording

const AUTOMATION_KEYS = ['agent_hub.title', 'agent_hub.loading', 'agent_hub.load_failed', 'agent_hub.stat.active_agents',
    'topbar_agents_active', 'topbar_agents_tooltip', 'menu_sec_ai_tools', 'menu_ai_agent_hub',
    'power_tools.cmd.agent_hub.title', 'topbar.tools.agents_hint', 'topbar.tools.menu_hint'];
const AUTOMATION_WORD = { it: /automazion/i, de: /automatisierung/i, en: /automation/i, fr: /automatisation/i, es: /automatizaci/i };

for (const lang of LANGS) {
    for (const [key, value] of Object.entries(LOCALES[lang])) {
        assert(!/\b10\/10\b|\b4\/4\b/.test(value), `${lang} ${key} holds a fixed count: ${value}`);
    }
    const label = LOCALES[lang].topbar_agents_active;
    assert(label.includes('{active}') && label.includes('{total}'), `${lang} topbar_agents_active needs {active}/{total}: ${label}`);
    for (const key of AUTOMATION_KEYS) {
        const value = LOCALES[lang][key];
        assert(typeof value === 'string', `${lang} ${key} missing`);
        assert(AUTOMATION_WORD[lang].test(value), `${lang} ${key} does not say automations: ${value}`);
        assert(!/agent/i.test(value), `${lang} ${key} still says agents: ${value}`);
    }
    assert(!('agent_hub.topbar_count' in LOCALES[lang]), `${lang} agent_hub.topbar_count is gone (topbar_agents_active has the count)`);
}
for (const [key, value] of Object.entries(LOCALES.it)) {
    if (/^(agent_hub\.|topbar_agents|menu_sec_ai_tools|menu_ai_agent_hub|power_tools\.cmd\.agent_hub\.)/.test(key)) {
        assert(!/agenti/i.test(value), `it ${key} says "agenti" for automations: ${value}`);
    }
}
// the badge has no fixed fallback and no static data-i18n that would show the raw placeholder
const hub = read('frontend/js/components/agent_hub.js');
const i18n = read('frontend/js/i18n.js');
assert(!/10\/10|4\/4/.test(hub + i18n), 'no fixed count in agent_hub.js or i18n.js');
assert(!hub.includes('data-i18n="topbar_agents_active"'), 'the badge label is filled with the real count only');
assert(hub.includes("'/api/ai/agents'"), 'the count comes from /api/ai/agents');

// ---------------------------------------------------------------- endpoint agent spelling

const ENDPOINT_KEY = /^(endpoint\.|logs\.|fim\.|vuln\.|winrm\.|fleet\.inventory\.endpoint_|server_msg\.endpoint\.|cloud\.|compliance\.detail\.inventory$|server_bk_verified_agent$|server_modal_|agent_shield\.|server_msg\.agent_shield\.|threat_title_agent_)/;
// names that are not the word: products, headers, files, variables, placeholders
const NOT_THE_WORD = /Agent Shield|User-Agent|OMNIA_ENDPOINT_AGENTS|docs\/AGENT\.md|agent\.json|omnia_server_agent\.py|\{agents?\}/g;
const SPELLING = {
    // [forbidden forms, the capitalised form allowed only at a sentence start]
    it: [/\bagents?\b/i, /\bAgent[ei]\b/g],
    de: [/\bAgents\b|\bagent(en)?\b/, null],
    en: [/\bagentes?\b/i, /\bAgents?\b/g],
    fr: [/\bagentes?\b/i, /\bAgents?\b/g],
    es: [/\bagents?\b/i, /\bAgentes?\b/g],
};
const atSentenceStart = (text, index) => index === 0 || /[.!?]\s+$/.test(text.slice(0, index));
const problems = [];
for (const lang of LANGS) {
    const [forbidden, capital] = SPELLING[lang];
    for (const [key, raw] of Object.entries(LOCALES[lang])) {
        if (!ENDPOINT_KEY.test(key)) continue;
        const value = raw.replace(NOT_THE_WORD, '');
        if (forbidden.test(value)) problems.push(`${lang} ${key}: ${raw}`);
        if (!capital) continue;
        for (const m of value.matchAll(capital)) {
            if (!atSentenceStart(value, m.index)) problems.push(`${lang} ${key} (capital mid-sentence): ${raw}`);
        }
    }
}
assert.deepStrictEqual(problems, [], 'endpoint agent spelling');

// ---------------------------------------------------------------- menu: SNMP and MENU_KEYS

global.window = { currentLang: 'en', canDo: () => true };
global.t = key => key;
global.tOpt = () => '';
global.escapeHTML = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
global.localStorage = { getItem: () => null, setItem: () => {} };

let navHtml = '';
const nav = { set innerHTML(v) { navHtml = v; }, get innerHTML() { return navHtml; }, setAttribute() {}, querySelectorAll: () => [] };
global.document = {
    getElementById: id => (id === 'sidebar-nav' ? nav : null),
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: () => ({ classList: { add() {}, remove() {} }, style: {} }),
    body: { appendChild() {} },
};
let allowedViews = null;
global.Omnia = { access: { canOpenView: view => allowedViews === null || allowedViews.includes(view) }, nav: {}, settings: {} };
new Function(read('frontend/js/navigation.js'))();

const items = Omnia.nav.menuItems();
const keys = items.map(item => item.key);
const snmp = items.find(item => item.key === 'snmp');
assert(snmp, 'SNMP is in the menu array');
assert.strictEqual(snmp.action, 'snmp');
assert.strictEqual(snmp.label, 'snmp.nav');
assert.strictEqual(snmp.visible, true);
const flows = items.find(item => item.key === 'traffico');
assert(flows && flows.action === 'traffico' && flows.label === 'flows.nav', 'Traffic stays its own entry');
assert.strictEqual(new Set(keys).size, keys.length, 'menu keys are unique');

const rust = read('backend/src/user_menu.rs');
const rustKeys = [...rust.match(/pub const MENU_KEYS: \[&str; \d+\] = \[([\s\S]*?)\];/)[1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
assert.deepStrictEqual(keys, rustKeys, 'navigation.js and user_menu.rs list the same menu keys');

window.renderSidebar();
assert(navHtml.includes('data-view="snmp"'), 'SNMP is drawn in the menu');

// ---------------------------------------------------------------- My menu only hides

const EVIL = '<img src=x onerror=alert(1)>';
let stored = ['snmp', 'metriche', 'scanner-lan', EVIL];
const puts = [];
const toasts = [];
window.showToast = (msg, type) => toasts.push([msg, type]);
global.Omnia.api = {
    get: async url => { assert.strictEqual(url, '/api/auth/me/menu'); return { hidden: stored }; },
    put: async (url, body) => {
        assert.strictEqual(url, '/api/auth/me/menu');
        puts.push(body);
        stored = body.hidden;
        return { hidden: body.hidden };
    },
};
// a restricted user: only the network area (and views open to everyone)
const user = { role: 'Worker', allowed_areas: ['infrastruttura-rete'] };
global.currentUser = user;
allowedViews = ['infrastruttura-rete', 'server', 'snmp', 'traffico', 'macchinari-ot', 'metriche', 'registro-log', 'vulnerabilita',
    'dispositivi-non-autorizzati', 'riepiloghi', 'centro-minacce', 'omnia-shield', 'endpoint'];

let paneHtml = '';
const pane = { set innerHTML(v) { paneHtml = v; }, get innerHTML() { return paneHtml; } };
const baseGetById = document.getElementById;
document.getElementById = id => (id === 'my-menu-root' ? pane : baseGetById(id));
// the module fills every .my-menu-root (Settings pane and the dialog of the user menu, session 19e)
const baseQueryAll = document.querySelectorAll;
document.querySelectorAll = selector => (selector === '.my-menu-root' ? [pane] : baseQueryAll(selector));

(async () => {
    new Function(read('frontend/js/views/settings_my_menu.js'))();
    await new Promise(resolve => setImmediate(resolve));

    // hidden entries are not drawn; entries outside the areas stay out though nothing hides them
    assert(!navHtml.includes('data-view="snmp"'), 'a hidden entry is not drawn');
    assert(!navHtml.includes('data-view="metriche"'), 'a hidden entry is not drawn');
    assert(navHtml.includes('data-view="traffico"'), 'a shown entry stays');
    for (const view of ['monitor-struttura', 'calendario', 'manutenzione', 'conformita']) {
        assert(!navHtml.includes(`data-view="${view}"`), `${view} stays outside the user's areas`);
    }
    // a key the menu does not know never adds an entry
    assert(!navHtml.includes('onerror'), 'unknown hidden keys never reach the markup');

    // Settings → My menu lists only what the user may open, escaped, with one switch each
    await Omnia.settings.myMenu.mount();
    const listed = [...paneHtml.matchAll(/data-args="([^"]+)"/g)].map(m => JSON.parse(m[1].replace(/&quot;/g, '"'))[0]);
    assert.deepStrictEqual(listed, items.filter(item => item.visible && allowedViews.includes(item.action)).map(item => item.key));
    assert(!listed.includes('calendario') && !listed.includes('scanner-lan'), 'entries outside the areas are not offered');
    assert(!paneHtml.includes(EVIL), 'nothing unescaped in the pane');
    assert(!/type="password"/.test(paneHtml), 'no password field');

    // switching an entry back on saves the new list and redraws the menu
    await Omnia.settings.myMenu.toggle('snmp', true);
    assert.deepStrictEqual(puts.at(-1), { hidden: ['metriche', 'scanner-lan', EVIL].filter(k => k !== EVIL) });
    assert(navHtml.includes('data-view="snmp"'), 'the menu is redrawn at once');
    await Omnia.settings.myMenu.toggle('traffico', false);
    assert(puts.at(-1).hidden.includes('traffico'));
    assert(!navHtml.includes('data-view="traffico"'));
    // the first view is never sent as hidden
    await Omnia.settings.myMenu.toggle('monitor-struttura', false);
    assert(!puts.at(-1).hidden.includes('monitor-struttura'));
    // "Restore all"
    await Omnia.settings.myMenu.restoreAll();
    assert.deepStrictEqual(puts.at(-1), { hidden: [] });
    assert(navHtml.includes('data-view="snmp"') && navHtml.includes('data-view="metriche"'));
    for (const view of ['monitor-struttura', 'calendario']) {
        assert(!navHtml.includes(`data-view="${view}"`), `restoring never widens access: ${view}`);
    }

    // a failed save keeps the menu as it was and says so
    const before = navHtml;
    Omnia.api.put = async () => { throw new Error('HTTP 500'); };
    await Omnia.settings.myMenu.toggle('snmp', false);
    assert.strictEqual(navHtml, before);
    assert.deepStrictEqual(toasts.at(-1), ['settings.my_menu.save_error', 'error']);

    console.log('test_menu_and_wording: ok');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
