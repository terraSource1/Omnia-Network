// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 4c (server acceptance tests): the app shell's own check, frontend/js/boot_guard.js and its
// use in frontend/app.js, DOM, fetch and scripts mocked:
// - the build id is read before the modules (no cache) and every module URL carries ?v=<build>;
//   not signed in, server down or an odd answer: plain URLs;
// - a module that does not load, an error thrown by a script of this server while the app starts or
//   an error in the start itself: the "Omnia did not load completely - Reload" bar (role=alert,
//   texts as textContent, the locale's or English when the locale itself failed), never a reload by
//   itself; the button reloads; nothing went wrong: no bar; errors of other origins do not count;
// - the bar is build_watch.js's element (one bar), kept in view without its stylesheet;
// - wiring: index.html loads it before app.js, the text is in the five locales.
//
//   node backend/tests/test_boot_guard_ui.js
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const SOURCE = read('frontend/js/boot_guard.js');
const APP = read('frontend/app.js');
const KEYS = ['common.build_update.shell_failed', 'common.build_update.reload'];
const ORIGIN = 'https://omnia.lan';
const BUILD = '0123456789abcdef';

const LOCALES = {};
for (const lang of ['it', 'de', 'en', 'fr', 'es']) {
    const host = {};
    new Function('window', read(`frontend/js/locales/${lang}.js`))(host);
    LOCALES[lang] = host.omniaLocales[lang];
    for (const key of KEYS) assert(LOCALES[lang][key], `${lang}: missing ${key}`);
}
const EN = LOCALES.en;

// ---- a tiny DOM ----
class El {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.style = {};
        this.hidden = false;
        this.textContent = '';
        this.className = '';
    }
    set innerHTML(v) { throw new Error('no innerHTML'); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k]; }
    addEventListener(type, fn) { this.listeners[type] = fn; }
    append(...kids) { kids.forEach(k => this.appendChild(k)); }
    appendChild(kid) { this.children.push(kid); if (this.onAppend) this.onAppend(kid); return kid; }
    querySelector(sel) { return this.all().find(e => sel === `.${e.className.split(' ')[0]}`) || null; }
    all() { return [this, ...this.children.flatMap(c => c.all())]; }
}

function harness({ answer = { status: 200, body: { version: '0.1.0', build: BUILD } }, locale = true, styled = true } = {}) {
    const body = new El('body');
    const head = new El('head');
    const env = { reloads: 0, fetches: [], errors: [] };
    const listeners = {};
    const win = {
        location: { origin: ORIGIN, reload: () => { env.reloads += 1; } },
        addEventListener: (type, fn) => { listeners[type] = fn; },
        removeEventListener: (type, fn) => { if (listeners[type] === fn) delete listeners[type]; },
        getComputedStyle: () => ({ position: styled ? 'fixed' : 'static' }),
    };
    if (locale) win.t = key => (key in EN ? EN[key] : key);
    const document = {
        body,
        head,
        readyState: 'complete',
        createElement: tag => new El(tag),
        getElementById: id => body.all().find(e => e.id === id) || null,
    };
    const fetchFake = async (url, opts) => {
        env.fetches.push([url, opts]);
        if (answer instanceof Error) throw answer;
        return { ok: answer.status === 200, status: answer.status, json: async () => answer.body };
    };
    const consoleFake = { error: (...args) => env.errors.push(args.join(' ')), debug() {} };
    new Function('window', 'document', 'fetch', 'console', SOURCE)(win, document, fetchFake, consoleFake);
    return {
        env, win, document, body, head, listeners,
        boot: win.Omnia.boot,
        bar: () => document.getElementById('omnia-build-update-bar'),
        fire: filename => listeners.error && listeners.error({ filename }),
    };
}

(async () => {
    // the build id, read once with no cache, ties every module URL to it
    {
        const h = harness();
        assert.strictEqual(await h.boot.readBuild(), BUILD);
        assert.strictEqual(h.env.fetches.length, 1);
        assert.strictEqual(h.env.fetches[0][0], '/api/system/version');
        assert.strictEqual(h.env.fetches[0][1].cache, 'no-store');
        assert.strictEqual(h.env.fetches[0][1].credentials, 'same-origin');
        assert.strictEqual(h.boot.build, BUILD);
        assert.strictEqual(h.boot.src('js/core.js'), `js/core.js?v=${BUILD}`);
    }
    // not signed in, server down, an odd build: plain URLs, the app still loads
    for (const answer of [{ status: 401, body: { detail: 'x' } }, new Error('down'), { status: 200, body: { build: '"><script>' } }, { status: 200, body: {} }]) {
        const h = harness({ answer });
        assert.strictEqual(await h.boot.readBuild(), null);
        assert.strictEqual(h.boot.src('js/core.js'), 'js/core.js');
    }

    // nothing went wrong: no bar
    {
        const h = harness();
        assert.strictEqual(h.boot.finish(), false);
        assert.strictEqual(h.bar(), null);
        assert.strictEqual(h.listeners.error, undefined, 'the error listener goes away after the start');
    }

    // a module that did not load: the bar, with the locale's texts, and only the button reloads
    {
        const h = harness();
        h.boot.failed('js/core.js');
        assert.strictEqual(h.boot.finish(), true);
        const bar = h.bar();
        assert(bar && !bar.hidden, 'bar shown');
        assert.strictEqual(bar.getAttribute('role'), 'alert');
        assert.strictEqual(bar.className, 'build-update-bar');
        const [title, , button] = bar.children;
        assert.strictEqual(title.textContent, EN['common.build_update.shell_failed']);
        assert.strictEqual(button.textContent, EN['common.build_update.reload']);
        assert.strictEqual(button.type, 'button');
        assert.strictEqual(h.env.reloads, 0, 'never a reload by itself');
        button.listeners.click();
        assert.strictEqual(h.env.reloads, 1, 'the button reloads');
        assert.deepStrictEqual(h.boot.problems, ['js/core.js']);
        assert(h.env.errors.some(e => e.includes('js/core.js')), 'the console says which part failed');
        // after the start, nothing else is noted
        h.boot.failed('late');
        assert.deepStrictEqual(h.boot.problems, ['js/core.js']);
    }

    // an error thrown by a script of this server while starting counts; one of a browser extension does not
    {
        const h = harness();
        h.fire('chrome-extension://abc/content.js');
        h.fire('');
        assert.strictEqual(h.boot.finish(), false, 'errors of other origins do not count');
        const g = harness();
        g.fire(`${ORIGIN}/js/navigation.js?v=${BUILD}`);
        assert.strictEqual(g.boot.finish(), true);
        assert.deepStrictEqual(g.boot.problems, [`/js/navigation.js?v=${BUILD}`]);
    }

    // the locale itself failed: English; no stylesheet: kept in view by hand
    {
        const h = harness({ locale: false, styled: false });
        h.boot.failed('js/i18n.js');
        h.boot.finish();
        assert.strictEqual(h.bar().children[0].textContent, EN['common.build_update.shell_failed']);
        assert.strictEqual(h.bar().children[2].textContent, 'Reload');
        assert.strictEqual(h.bar().style.position, 'fixed');
        const styled = harness();
        styled.boot.failed('x');
        styled.boot.finish();
        assert.strictEqual(styled.bar().style.position, undefined, 'the stylesheet places it');
    }

    // build_watch.js's bar already on the page: the same element, one bar
    {
        const h = harness();
        const existing = new El('div');
        existing.id = 'omnia-build-update-bar';
        existing.className = 'build-update-bar';
        const title = new El('span');
        title.className = 'build-update-text';
        title.textContent = EN['common.build_update.title'];
        existing.append(title);
        existing.hidden = true;
        h.body.appendChild(existing);
        h.boot.failed('x');
        h.boot.finish();
        assert.strictEqual(h.body.all().filter(e => e.id === 'omnia-build-update-bar').length, 1);
        assert.strictEqual(h.bar(), existing);
        assert(!existing.hidden);
        assert.strictEqual(title.textContent, EN['common.build_update.shell_failed']);
    }

    // app.js: the build first, every module with ?v=, a module that fails and an error in the start
    async function runApp({ build = BUILD, failing = null, throwing = false } = {}) {
        const document = { readyState: 'complete', head: new El('head'), body: new El('body'), getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], createElement: tag => new El(tag), addEventListener() {} };
        const calls = { failed: [], finish: 0, srcs: [] };
        const win = {
            omniaI18nReady: Promise.resolve(),
            Omnia: {
                boot: {
                    readBuild: async () => build,
                    src: p => (build ? `${p}?v=${build}` : p),
                    failed: what => calls.failed.push(what),
                    finish: () => { calls.finish += 1; },
                    build,
                },
            },
        };
        win.applyBranding = undefined;
        document.head.onAppend = script => {
            calls.srcs.push(script.src);
            setImmediate(() => (failing && script.src.startsWith(failing) ? script.onerror(new Error('404')) : script.onload()));
        };
        const fetchFake = async () => { throw new Error('offline'); };
        const consoleFake = { error() {}, debug() {} };
        // initApp throws on purpose: renderSidebar is called first in the guest branch
        const renderSidebar = throwing ? () => { throw new TypeError('x is not a function'); } : undefined;
        new Function('window', 'document', 'fetch', 'console', 'renderSidebar', 'Omnia', APP)(win, document, fetchFake, consoleFake, renderSidebar, win.Omnia);
        for (let i = 0; i < 2000 && calls.finish === 0; i++) await new Promise(r => setImmediate(r));
        return calls;
    }
    {
        const calls = await runApp();
        assert(calls.srcs.length > 100, 'every module requested');
        assert(calls.srcs.every(s => s.endsWith(`?v=${BUILD}`)), 'every module URL carries the build');
        assert.deepStrictEqual(calls.failed, []);
        assert.strictEqual(calls.finish, 1, 'finish once, after the start');
        const failed = await runApp({ failing: 'js/core.js' });
        assert.deepStrictEqual(failed.failed, ['js/core.js'], 'the module that did not load is noted');
        assert(failed.srcs.length === calls.srcs.length, 'the other modules still load');
        const thrown = await runApp({ throwing: true });
        assert.deepStrictEqual(thrown.failed, ['initApp'], 'an error in the start is noted');
        assert.strictEqual(thrown.finish, 1);
        const plain = await runApp({ build: null });
        assert(plain.srcs.every(s => !s.includes('?v=')), 'no build: plain URLs');
    }

    // wiring
    const index = read('frontend/index.html');
    const guard = index.indexOf('<script src="js/boot_guard.js"></script>');
    assert(guard > 0 && guard < index.indexOf('<script src="app.js"></script>'), 'index.html loads boot_guard.js right before app.js');
    assert(!APP.includes("'js/boot_guard.js'"), 'not one of the modules app.js loads');
    assert(/script\.src = boot\.src\(modules\[idx\]\)/.test(APP));
    assert(/script\.src = boot\.src\(src\)/.test(APP), 'the 3D libraries too');
    assert(/boot\.readBuild\(\)\.then\(\(\) => loadModule\(0\)/.test(APP), 'the build before the first module');
    assert(!read('frontend/login.html').includes('boot_guard'), 'the frozen login page is untouched');

    console.log('test_boot_guard_ui: all checks passed');
})().catch(err => {
    console.error(err);
    process.exit(1);
});
