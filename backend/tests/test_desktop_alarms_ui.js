// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4l (Omnia as an installed web app): frontend/js/components/desktop_alarms.js and
// frontend/sw.js, browser APIs mocked:
// - loading the module registers sw.js in a secure context and never asks for the permission;
// - a HIGH/CRITICAL threat gives one system notification whose text is the severity and the kind of
//   threat only (no device name, IP, MAC or details); LOW/MEDIUM give none;
// - the switch (localStorage, this browser) turns them off; the permission is asked only by a click;
// - sw.js caches nothing and has no fetch handler; manifest.json is the installable app;
// - wiring: app.js loads the module, the texts are in the five locales.
//
//   node backend/tests/test_desktop_alarms_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/components/desktop_alarms.js');

const KEYS = ['config.sec.desktop.name', 'config.sec.desktop.desc', 'desktop_alarms.title_critical', 'desktop_alarms.title_high',
    'desktop_alarms.body_generic', 'desktop_alarms.body_disconnect', 'desktop_alarms.unsupported', 'desktop_alarms.blocked',
    'desktop_alarms.offer', 'desktop_alarms.enable', 'desktop_alarms.switch', 'desktop_alarms.test', 'desktop_alarms.test_title',
    'desktop_alarms.test_body', 'desktop_alarms.switched_off', 'desktop_alarms.install_hint'];
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    for (const key of KEYS) assert(host.omniaLocales[lang][key], `${lang}: missing ${key}`);
}

function load({ secure = true, permission = 'default', worker = true, stored = {} } = {}) {
    const shown = [];
    const registered = [];
    const asked = [];
    const storage = { ...stored };
    const Notification = function(title, options) { this.close = () => {}; shown.push({ via: 'page', title, options, note: this }); };
    Notification.permission = permission;
    Notification.requestPermission = async () => { asked.push(1); Notification.permission = 'granted'; return 'granted'; };
    const registration = { active: {}, showNotification: async (title, options) => { shown.push({ via: 'worker', title, options }); } };
    const win = {
        isSecureContext: secure,
        Notification,
        t: key => key,
        showToast: () => {},
        Omnia: { nav: { threatTitle: type => `kind:${type}` } }
    };
    const navigator = worker ? { serviceWorker: {
        register: async url => { registered.push(url); return registration; },
        getRegistration: async () => registration
    } } : {};
    const localStorage = {
        getItem: k => (k in storage ? storage[k] : null),
        setItem: (k, v) => { storage[k] = String(v); },
        removeItem: k => { delete storage[k]; }
    };
    new Function('window', 'document', 'navigator', 'localStorage', 'Omnia', SOURCE)(win, { getElementById: () => null }, navigator, localStorage, win.Omnia);
    return { win, shown, registered, asked, storage, Notification };
}

const tick = () => new Promise(resolve => setImmediate(resolve));

(async () => {
    // 1. load: the worker is registered from the root, no permission prompt
    let env = load();
    assert.deepStrictEqual(env.registered, ['sw.js']);
    assert.strictEqual(env.asked.length, 0, 'never asks on page load');
    assert.strictEqual(load({ secure: false }).registered.length, 0, 'no service worker over plain http');

    // 2. a serious threat: severity + kind only
    env = load({ permission: 'granted' });
    const threat = { id: 7, severity: 'CRITICAL', threat_type: 'WEB_EXPLOIT_ATTEMPT', source_ip: '10.1.2.3', source_mac: 'AA:BB:CC:DD:EE:FF', hostname: 'pc-secret', details: 'user mario on 10.1.2.3' };
    env.win.Omnia.desktopAlarms.notifyThreat(threat);
    env.win.Omnia.desktopAlarms.notifyThreat({ ...threat, id: 8, severity: 'HIGH' });
    env.win.Omnia.desktopAlarms.notifyThreat({ ...threat, id: 9, severity: 'MEDIUM' });
    env.win.Omnia.desktopAlarms.notifyThreat({ ...threat, id: 10, severity: 'low' });
    await tick();
    assert.strictEqual(env.shown.length, 2, 'HIGH and CRITICAL only');
    assert.deepStrictEqual(env.shown.map(n => n.title), ['desktop_alarms.title_critical', 'desktop_alarms.title_high']);
    for (const n of env.shown) {
        assert.strictEqual(n.via, 'worker', 'shown through the service worker (its click focuses Omnia)');
        assert.strictEqual(n.options.body, 'kind:WEB_EXPLOIT_ATTEMPT');
        const text = JSON.stringify(n);
        for (const secret of ['10.1.2.3', 'AA:BB', 'pc-secret', 'mario']) assert(!text.includes(secret), `${secret} leaked: ${text}`);
    }
    assert.strictEqual(env.shown[0].options.tag, 'omnia-threat-7', 'one notification per threat');

    // 3. no worker: a page notification whose click focuses the window
    env = load({ permission: 'granted', worker: false });
    let focused = 0;
    env.win.focus = () => { focused += 1; };
    await env.win.Omnia.desktopAlarms.show('t', 'b', 'x');
    assert.strictEqual(env.shown[0].via, 'page');
    env.shown[0].note.onclick();
    assert.strictEqual(focused, 1, 'a click brings Omnia to the front');

    // 4. the switch (this browser only) and the permission
    env = load({ permission: 'granted', stored: { omnia_system_notifications_off: '1' } });
    env.win.Omnia.desktopAlarms.notifyThreat(threat);
    await tick();
    assert.strictEqual(env.shown.length, 0, 'switched off in this browser');
    env.win.desktopAlarmsSwitch(true);
    assert.strictEqual(env.win.Omnia.desktopAlarms.enabled(), true);
    env.win.desktopAlarmsSwitch(false);
    assert.strictEqual(env.storage.omnia_system_notifications_off, '1');
    env = load({ permission: 'default' });
    env.win.Omnia.desktopAlarms.notifyThreat(threat);
    await tick();
    assert.strictEqual(env.shown.length, 0, 'nothing without the permission');
    await env.win.desktopAlarmsAsk();
    assert.strictEqual(env.asked.length, 1, 'asked after the click');

    // 5. the settings card: a button before the permission, the switch after it
    assert(load().win.Omnia.settings.renderDesktopAlarmsCard().includes('data-on-click="desktopAlarmsAsk"'));
    const granted = load({ permission: 'granted' }).win.Omnia.settings.renderDesktopAlarmsCard();
    assert(granted.includes('id="desktop-alarms-switch"') && granted.includes('checked'));
    assert(load({ permission: 'denied' }).win.Omnia.settings.renderDesktopAlarmsCard().includes('desktop_alarms.blocked'));

    // 6. the service worker stores nothing and lets every request through untouched
    const sw = read('frontend/sw.js').replace(/^\s*\/\/.*$/gm, '');
    assert(!/caches\b|addEventListener\(\s*['"]fetch/.test(sw), 'sw.js must not cache or intercept requests');
    assert(/skipWaiting/.test(sw) && /clients\.claim/.test(sw), 'a new version takes over at once');
    assert(/notificationclick/.test(sw) && /focus\(\)/.test(sw));

    // 7. manifest and wiring
    const manifest = JSON.parse(read('frontend/manifest.json'));
    assert.strictEqual(manifest.name, 'Omnia-Network');
    assert.strictEqual(manifest.display, 'standalone');
    assert.strictEqual(manifest.theme_color, '#2b5f91');
    for (const size of ['192x192', '512x512']) assert(manifest.icons.some(i => i.sizes === size && i.purpose === 'any'), size);
    assert(manifest.icons.some(i => i.purpose === 'maskable'));
    for (const icon of manifest.icons) assert(fs.existsSync(path.join(ROOT, 'frontend', icon.src)), icon.src);
    assert(read('frontend/app.js').includes("'js/components/desktop_alarms.js'"));
    assert(read('frontend/index.html').includes('<link rel="manifest" href="manifest.json">'));
    console.log('OK: installed web app (manifest, service worker) and system notifications for serious alarms');
})().catch(err => { console.error(err); process.exit(1); });
