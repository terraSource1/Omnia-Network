// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-ssh part D, the open page follows a go-live (frontend/js/build_watch.js), DOM and API mocked:
// - the build read at load is the known one; the same build again shows nothing;
// - a different build shows the "Omnia has been updated" bar (role=status, texts as textContent);
// - clean page: one automatic reload after 10 s, remembered in sessionStorage; the same build id
//   never reloads by itself again (no loop), the button still does;
// - typed text still on screen, a focused field or an open dialog: no automatic reload, the bar waits
//   for the button; a closed (hidden) dialog does not block;
// - sessionStorage not writable: never an automatic reload; server down: nothing happens;
// - polling is a background request (it never keeps the idle session alive);
// - wiring: app.js loads and starts it, the WebSocket asks again after a reconnection.
//
//   node backend/tests/test_build_watch_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/build_watch.js');

const EN = (() => {
    const host = {};
    new Function('window', read('frontend/js/locales/en.js'))(host);
    return host.omniaLocales.en;
})();
const t = key => {
    assert(key in EN, `missing locale key ${key}`);
    return EN[key];
};
for (const lang of ['it', 'de', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    for (const key of ['common.build_update.title', 'common.build_update.reload', 'common.build_update.auto', 'common.build_update.wait']) {
        assert(host.omniaLocales[lang][key], `${lang}: missing ${key}`);
    }
}

// ---- a tiny DOM ----
class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.nodeType = 1;
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.hidden = false;
        this.isConnected = false;
        this.shown = true;
        this.textContent = '';
        this.value = '';
        this.defaultValue = '';
        this.matchesEditable = false;
    }
    set innerHTML(v) { throw new Error('build_watch.js must not write innerHTML'); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k]; }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    append(...kids) { kids.forEach(k => this.appendChild(k)); }
    appendChild(kid) { this.children.push(kid); kid.isConnected = this.isConnected; kid.children.forEach(c => { c.isConnected = this.isConnected; }); return kid; }
    getClientRects() { return this.shown ? [{}] : []; }
    matches() { return this.matchesEditable; }
    all() { return [this, ...this.children.flatMap(c => c.all())]; }
}

function harness({ storage = 'ok' } = {}) {
    const body = new El('body');
    body.isConnected = true;
    const surfaces = [];
    const store = {};
    const docListeners = {};
    const timers = [];
    const calls = [];
    const env = { builds: [], reloads: 0, active: body };
    const document = {
        body,
        get activeElement() { return env.active; },
        createElement: tag => new El(tag),
        getElementById: id => body.all().find(e => e.id === id) || null,
        querySelectorAll: () => surfaces.filter(s => s.isConnected),
        addEventListener: (type, fn, capture) => { assert.strictEqual(capture, true); docListeners[type] = fn; },
    };
    const sessionStorage = {
        getItem: k => { if (storage === 'throws') throw new Error('blocked'); return k in store ? store[k] : null; },
        setItem: (k, v) => { if (storage !== 'ok') { if (storage === 'throws') throw new Error('blocked'); return; } store[k] = String(v); },
    };
    const win = {
        sessionStorage,
        location: { reload: () => { env.reloads += 1; } },
        getComputedStyle: el => ({ display: el.shown ? 'block' : 'none', visibility: 'visible' }),
    };
    const Omnia = {
        api: {
            get: async (url, opts) => {
                calls.push([url, opts]);
                const next = env.builds.shift();
                if (next instanceof Error) throw next;
                return next === undefined ? null : { version: '0.1.0', build: next };
            },
        },
    };
    const setTimeoutFake = (fn, ms) => { timers.push({ fn, ms, live: true, kind: 'timeout' }); return timers.length; };
    const clearTimeoutFake = id => { if (timers[id - 1]) timers[id - 1].live = false; };
    const setIntervalFake = (fn, ms) => { timers.push({ fn, ms, live: true, kind: 'interval' }); return timers.length; };
    new Function('window', 'document', 'Omnia', 't', 'setTimeout', 'clearTimeout', 'setInterval', SOURCE)(
        win, document, Omnia, t, setTimeoutFake, clearTimeoutFake, setIntervalFake);
    const api = {
        env, store, calls, surfaces, docListeners, Omnia, document,
        bar: () => document.getElementById('omnia-build-update-bar'),
        hint: () => document.getElementById('omnia-build-update-bar-hint').textContent,
        pendingReload: () => timers.filter(x => x.live && x.kind === 'timeout'),
        fireReloadTimer() {
            const pending = api.pendingReload();
            assert.strictEqual(pending.length, 1, 'one reload timer');
            assert.strictEqual(pending[0].ms, 10000);
            pending[0].live = false;
            pending[0].fn();
        },
        interval: () => timers.find(x => x.kind === 'interval'),
        async check(build) {
            env.builds.push(build);
            await Omnia.buildWatch.check();
        },
        async start(build) {
            env.builds.push(build);
            Omnia.buildWatch.start();
            await new Promise(r => setImmediate(r));
        },
    };
    return api;
}

function field(h, { typed }) {
    const input = new El('input');
    input.defaultValue = 'old';
    input.value = typed ? 'new text' : 'old';
    h.document.body.appendChild(input);
    h.docListeners.input({ target: input });
    return input;
}

(async () => {
    // load, the same build again, then a go-live on a clean page
    {
        const h = harness();
        await h.start('aaaa');
        assert.strictEqual(h.interval().ms, 60000, 'polls every 60 s');
        assert.deepStrictEqual(h.calls[0], ['/api/system/version', { orNull: true, background: true, cache: 'no-store' }]);
        await h.check('aaaa');
        assert.strictEqual(h.bar(), null, 'same build: no bar');
        await h.check(new Error('server restarting'));
        assert.strictEqual(h.bar(), null, 'server down: nothing');
        await h.check('bbbb');
        const bar = h.bar();
        assert(bar && !bar.hidden, 'bar shown');
        assert.strictEqual(bar.getAttribute('role'), 'status');
        assert.strictEqual(bar.getAttribute('aria-live'), 'polite');
        assert.deepStrictEqual(bar.children.map(c => c.textContent),
            [EN['common.build_update.title'], EN['common.build_update.auto'], EN['common.build_update.reload']]);
        assert.strictEqual(bar.children[2].tagName, 'BUTTON');
        assert.strictEqual(bar.children[2].type, 'button');
        await h.check('bbbb');
        assert.strictEqual(h.pendingReload().length, 1, 'the same new build does not arm a second timer');
        h.fireReloadTimer();
        assert.strictEqual(h.env.reloads, 1, 'clean page: reloads by itself');
        assert.strictEqual(h.store.omnia_build_auto_reloaded, 'bbbb');

        // after the reload, the same build id never reloads by itself again (no loop)
        const again = harness();
        Object.assign(again.store, h.store);
        await again.start('aaaa');
        await again.check('bbbb');
        assert.strictEqual(again.pendingReload().length, 0, 'no second automatic reload for bbbb');
        assert.strictEqual(again.hint(), EN['common.build_update.wait']);
        assert.strictEqual(again.env.reloads, 0);
        again.bar().children[2].listeners.click();
        assert.strictEqual(again.env.reloads, 1, 'the button still reloads');
    }

    // typed text still on screen: waits for the button; untouched or reverted fields do not block
    {
        const h = harness();
        await h.start('aaaa');
        const typed = field(h, { typed: true });
        await h.check('bbbb');
        h.fireReloadTimer();
        assert.strictEqual(h.env.reloads, 0, 'dirty form: no automatic reload');
        assert.strictEqual(h.hint(), EN['common.build_update.wait']);
        assert.strictEqual(h.store.omnia_build_auto_reloaded, undefined);
        h.bar().children[2].listeners.click();
        assert.strictEqual(h.env.reloads, 1);

        typed.value = typed.defaultValue;
        assert.strictEqual(h.Omnia.buildWatch.isPageIdle(), true, 'typed back to the original: clean');
        typed.value = 'changed again';
        typed.isConnected = false;
        assert.strictEqual(h.Omnia.buildWatch.isPageIdle(), true, 'a field of a closed view is forgotten');
        const checkbox = new El('input');
        checkbox.type = 'checkbox';
        checkbox.defaultChecked = false;
        checkbox.checked = true;
        h.document.body.appendChild(checkbox);
        h.docListeners.change({ target: checkbox });
        assert.strictEqual(h.Omnia.buildWatch.isPageIdle(), false, 'a ticked checkbox is a change');
        // a value set by code (no input event) never counts
        const loaded = new El('textarea');
        loaded.value = 'loaded from the server';
        checkbox.checked = false;
        h.document.body.appendChild(loaded);
        assert.strictEqual(h.Omnia.buildWatch.isPageIdle(), true);
    }

    // a focused field or an open dialog: waits; a hidden dialog does not block
    {
        const h = harness();
        await h.start('aaaa');
        const input = new El('input');
        input.matchesEditable = true;
        h.document.body.appendChild(input);
        h.env.active = input;
        await h.check('bbbb');
        h.fireReloadTimer();
        assert.strictEqual(h.env.reloads, 0, 'focused field: no automatic reload');

        const d = harness();
        await d.start('aaaa');
        const modal = new El('div');
        d.document.body.appendChild(modal);
        d.surfaces.push(modal);
        await d.check('cccc');
        d.fireReloadTimer();
        assert.strictEqual(d.env.reloads, 0, 'open dialog: no automatic reload');
        modal.shown = false;
        assert.strictEqual(d.Omnia.buildWatch.isPageIdle(), true, 'a hidden dialog does not count');
        modal.shown = true;
        modal.hidden = true;
        assert.strictEqual(d.Omnia.buildWatch.isPageIdle(), true, 'a [hidden] dialog does not count');
    }

    // the build goes back (rollback): the bar goes away and its timer with it
    {
        const h = harness();
        await h.start('aaaa');
        await h.check('bbbb');
        await h.check('aaaa');
        assert.strictEqual(h.bar().hidden, true);
        assert.strictEqual(h.pendingReload().length, 0);
    }

    // sessionStorage that throws or does not keep the value: never an automatic reload
    for (const storage of ['throws', 'drops']) {
        const h = harness({ storage });
        await h.start('aaaa');
        await h.check('bbbb');
        if (h.pendingReload().length) h.fireReloadTimer();
        assert.strictEqual(h.env.reloads, 0, `sessionStorage ${storage}: no automatic reload`);
    }

    // start() runs once per page
    {
        const h = harness();
        await h.start('aaaa');
        h.Omnia.buildWatch.start();
        assert.strictEqual(h.calls.length, 1);
    }

    // session 4c: started with the build the modules were loaded with (boot_guard.js), a server
    // already on another build shows the bar at the first read; the same build shows nothing
    {
        const h = harness();
        h.env.builds.push('bbbb');
        h.Omnia.buildWatch.start('aaaa');
        await new Promise(r => setImmediate(r));
        assert(h.bar() && !h.bar().hidden, 'a newer server at the first read: bar');
        const same = harness();
        same.env.builds.push('aaaa');
        same.Omnia.buildWatch.start('aaaa');
        await new Promise(r => setImmediate(r));
        assert.strictEqual(same.bar(), null, 'the build the page loaded with: nothing');
    }

    // wiring
    const app = read('frontend/app.js');
    assert(app.indexOf("'js/build_watch.js'") > app.indexOf("'js/i18n.js'"), 'app.js loads build_watch.js after i18n.js');
    assert(/Omnia\.buildWatch\.start\(boot\.build\)/.test(app), 'app.js starts it after the login, from the build it loaded');
    const ws = read('frontend/js/views/fleet_monitor_ws.js');
    assert(/onopen[\s\S]{0,300}fleetWSWasClosed && Omnia\.buildWatch\) Omnia\.buildWatch\.check\(\)/.test(ws), 'reconnection asks for the build');
    assert(/onclose[\s\S]{0,120}fleetWSWasClosed = true/.test(ws));
    assert(/\.build-update-bar\s*\{[^}]*bottom:/.test(read('frontend/css/updates.css')), 'the bar sits at the bottom, away from the toolbar');

    console.log('test_build_watch_ui: all checks passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
