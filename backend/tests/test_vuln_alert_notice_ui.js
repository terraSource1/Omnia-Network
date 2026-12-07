// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-ssh part C: "Omnia finds vulnerabilities but cannot tell you" (frontend/js/components/
// alert_channels.js). With a mocked GET /api/alerts/status and a small DOM: an Admin with no channel
// configured and enabled sees the notice on the Threat centre / Vulnerabilities slot, the dashboard
// banner and a topbar badge; one active channel (e-mail, Telegram or webhook) hides all three; other
// users see none of it and keep the old dismissible e-mail warning; every text goes in as text, never
// as HTML; the Threat centre and the Vulnerabilities page mount the notice; texts in 5 languages.
//
//   node backend/tests/test_vuln_alert_notice_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/components/alert_channels.js');
const EVIL = '<img src=x onerror=alert(1)>';

function loadLocale(lang) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    return host.omniaLocales[lang];
}
const LANGS = ['en', 'it', 'de', 'fr', 'es'];
const EN = loadLocale('en');
let hostile = false;
const t = key => (hostile ? `${EVIL}${key}` : (key in EN ? EN[key] : key));

// ------------------------------------------------------------------ a small DOM

class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.className = '';
        this.textContent = '';
        this.hidden = false;
        this.parentNode = null;
        this.id = '';
        this.title = '';
        this.type = '';
    }
    get isConnected() {
        let node = this;
        while (node.parentNode) node = node.parentNode;
        return node === body;
    }
    get lastChild() { return this.children[this.children.length - 1] || null; }
    set innerHTML(value) { throw new Error(`innerHTML used with ${value}`); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
    append(...els) { els.forEach(e => { e.parentNode = this; this.children.push(e); }); }
    prepend(e) { e.parentNode = this; this.children.unshift(e); }
    insertBefore(e, ref) {
        e.parentNode = this;
        const i = this.children.indexOf(ref);
        this.children.splice(i < 0 ? this.children.length : i, 0, e);
    }
    remove() {
        if (!this.parentNode) return;
        const list = this.parentNode.children;
        list.splice(list.indexOf(this), 1);
        this.parentNode = null;
    }
    has(cls) { return this.className.split(/\s+/).includes(cls); }
    walk(out = []) { this.children.forEach(c => { out.push(c); c.walk(out); }); return out; }
    querySelectorAll(selector) {
        const scoped = selector.match(/^:scope > \.([\w-]+)$/);
        if (scoped) return this.children.filter(c => c.has(scoped[1]));
        const cls = selector.match(/^\.([\w-]+)$/);
        assert(cls, `selector ${selector} not mocked`);
        return this.walk().filter(c => c.has(cls[1]));
    }
    text() { return [this.textContent, ...this.children.map(c => c.text())].filter(Boolean).join(' '); }
}

const body = new El('body');
const topbar = new El('header');
const updateBadge = new El('button');
updateBadge.id = 'topbar-update-badge';
body.append(topbar);
topbar.append(updateBadge);
const document = {
    createElement: tag => new El(tag),
    getElementById: id => body.walk().find(el => el.id === id) || null,
    querySelectorAll: selector => body.querySelectorAll(selector)
};

// ------------------------------------------------------------------ window and API mocks

let admin = true;
let status = null;
let requests = 0;
const off = { configured: false, enabled: false, min_severity: 'MEDIUM' };
const on = { configured: true, enabled: true, min_severity: 'HIGH' };
const window = {
    canDo: level => (level === 'admin' ? admin : true),
    t: (key, params) => t(key, params),
    Notification: undefined
};
const Omnia = {
    api: {
        get: async url => {
            assert.strictEqual(url, '/api/alerts/status');
            requests += 1;
            return status;
        }
    }
};
const settle = () => new Promise(resolve => setImmediate(resolve));
const setStatus = async next => {
    status = next;
    await window.refreshAlertChannelStatus();
};
const notices = root => root.querySelectorAll('.vuln-alert-notice');
const badge = () => document.getElementById('topbar-alerts-off-badge');

function slot() {
    const view = new El('div');
    const container = new El('div');
    view.append(container);
    body.append(view);
    return container;
}

(async () => {
    // ------------------------------------------------------------------ source rules
    assert(!/innerHTML/.test(SOURCE), 'the component builds its DOM with textContent only');
    assert(!/type=["']password/.test(SOURCE));
    for (const [file, slotId] of [['frontend/js/views/vuln_view.js', 'vuln-alert-notice-slot'], ['frontend/js/views/threat_news_view.js', 'tn-alert-notice-slot']]) {
        const view = read(file);
        assert(view.includes(`<div id="${slotId}"></div>`) && view.includes(`Omnia.alerts.mountVulnNotice(state.root.querySelector('#${slotId}'))`), `${file} mounts the notice`);
    }
    assert(read('frontend/js/views/fleet_sectors.js').includes('window.mountAlertChannelBanner(content.firstElementChild)'), 'the dashboard mounts the banner');
    assert(read('frontend/js/views/settings_email.js').includes('window.refreshAlertChannelStatus()'), 'saving the e-mail settings refreshes the notice');
    for (const lang of LANGS) {
        const L = loadLocale(lang);
        for (const key of ['alerts_status.vuln_title', 'alerts_status.vuln_desc', 'alerts_status.open_notification_settings', 'alerts_status.badge',
            'iot.result.to_check_sent', 'iot.result.to_check_failed']) {
            assert(typeof L[key] === 'string' && L[key].trim(), `${lang}: ${key}`);
        }
    }

    // ------------------------------------------------------------------ an Admin, no channel at all
    status = { email: off, webhook: off, telegram: off, realtime: true };
    new Function('window', 'document', 'Omnia', 'localStorage', 'sessionStorage', SOURCE)(window, document, Omnia, undefined, undefined);
    await settle();
    assert(badge(), 'the badge is created at load');
    assert.strictEqual(topbar.children.indexOf(badge()), topbar.children.indexOf(updateBadge) - 1, 'right before the update badge');
    assert.strictEqual(badge().hidden, false);
    assert.strictEqual(badge().title, EN['alerts_status.vuln_title']);
    assert.strictEqual(badge().getAttribute('data-on-click'), 'openEmailAlertSettings');
    assert.strictEqual(typeof window.openEmailAlertSettings, 'function', 'the click handler resolves');
    assert(badge().text().includes(EN['alerts_status.badge']));

    const threatCentre = slot();
    await Omnia.alerts.mountVulnNotice(threatCentre);
    await Omnia.alerts.mountVulnNotice(threatCentre);
    const [notice, ...more] = notices(threatCentre);
    assert(notice && !more.length, 'one notice, mounted twice');
    assert.strictEqual(threatCentre.children[0], notice, 'first in its slot');
    assert.strictEqual(notice.getAttribute('role'), 'alert');
    assert(notice.text().includes(EN['alerts_status.vuln_title']) && notice.text().includes(EN['alerts_status.vuln_desc']));
    assert.strictEqual(EN['alerts_status.vuln_title'], 'Omnia finds vulnerabilities but cannot tell you');
    const buttons = notice.walk().filter(el => el.tagName === 'BUTTON');
    assert.deepStrictEqual(buttons.map(b => [b.getAttribute('data-on-click'), b.textContent]), [['openEmailAlertSettings', EN['alerts_status.open_notification_settings']]], 'no dismiss button');

    // the dashboard banner says the same for an Admin, and cannot be dismissed
    const dashboard = slot();
    await window.mountAlertChannelBanner(dashboard);
    assert.strictEqual(notices(dashboard).length, 1);
    assert(!dashboard.walk().some(el => el.getAttribute('data-on-click') === 'dismissEmailAlertWarning'));

    // configured but switched off is still no channel
    await setStatus({ email: off, webhook: { ...on, enabled: false }, telegram: off, realtime: true });
    assert.strictEqual(badge().hidden, false);

    // ------------------------------------------------------------------ one channel on: everything goes
    for (const [name, next] of [['telegram', { email: off, webhook: off, telegram: on }], ['webhook', { email: off, webhook: on, telegram: off }], ['email', { email: on, webhook: off, telegram: off }]]) {
        await setStatus({ email: off, webhook: off, telegram: off });
        await Omnia.alerts.mountVulnNotice(threatCentre);
        assert.strictEqual(notices(threatCentre).length, 1, name);
        await setStatus(next);
        assert.strictEqual(badge().hidden, true, `${name}: badge hidden`);
        assert.strictEqual(notices(body).length, 0, `${name}: every notice removed`);
        await Omnia.alerts.mountVulnNotice(threatCentre);
        await window.mountAlertChannelBanner(dashboard);
        assert.strictEqual(notices(body).length, 0, `${name}: none mounted`);
    }

    // ------------------------------------------------------------------ texts are text, even hostile ones
    await setStatus({ email: off, webhook: off, telegram: off });
    hostile = true;
    const hostileSlot = slot();
    await Omnia.alerts.mountVulnNotice(hostileSlot);
    const hostileNotice = notices(hostileSlot)[0];
    assert(hostileNotice.text().includes(EVIL), 'kept as text');
    assert(!hostileNotice.walk().some(el => el.tagName === 'IMG'), 'never parsed as HTML');
    hostile = false;

    // ------------------------------------------------------------------ other users: nothing new
    admin = false;
    const before = requests;
    const workerSlot = slot();
    await Omnia.alerts.mountVulnNotice(workerSlot);
    assert.strictEqual(requests, before, 'no request for the notice');
    assert.strictEqual(notices(workerSlot).length, 0);
    await window.refreshAlertChannelStatus();
    assert.strictEqual(badge().hidden, true, 'no badge');
    const workerDashboard = slot();
    await window.mountAlertChannelBanner(workerDashboard);
    assert.strictEqual(notices(workerDashboard).length, 0);
    // session 4j (V3-25): no e-mail warning below Admin, who cannot open the SMTP settings
    assert.strictEqual(workerDashboard.querySelectorAll(':scope > .alert-channel-banner').length, 0, 'no e-mail warning for a worker');

    console.log('test_vuln_alert_notice_ui: all checks passed');
})().catch(e => {
    console.error(e);
    process.exit(1);
});
