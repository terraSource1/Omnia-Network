// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - the app shell's own check (session 4c, server acceptance tests).
// Loaded by index.html right before app.js, with no other module needed:
// - before the modules load it reads the build id of the running server (GET /api/system/version,
//   no cache); app.js then asks for every module as `js/x.js?v=<build>`, so a new build never meets
//   a module the browser kept from an older one, and build_watch.js starts from this build id;
// - while the modules load it notes a module that does not load and an error thrown by one of them
//   or by the start of the app; when the start is over and something went wrong, a bar "Omnia did
//   not load completely - Reload" appears instead of an empty page (the symptom seen right after a
//   go-live: a dash in every card, an empty menu, "User" instead of the name).
// The bar is the same element as build_watch.js's ("Omnia has been updated"); it never reloads by
// itself. Texts come from the locale when it loaded, in English otherwise; never innerHTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const VERSION_URL = '/api/system/version';
    const BUILD_RE = /^[0-9a-f]{8,64}$/;
    const VERSION_TIMEOUT_MS = 5000;
    const BAR_ID = 'omnia-build-update-bar';
    const FALLBACK = {
        'common.build_update.shell_failed': 'Omnia did not load completely, probably because a new version is available.',
        'common.build_update.reload': 'Reload'
    };

    const state = { build: null, loading: true, problems: [] };

    function text(key) {
        try {
            const value = typeof window.t === 'function' ? window.t(key) : '';
            if (typeof value === 'string' && value && value !== key) return value;
        } catch (e) {
            // the locale module is the one that failed: English below
        }
        return FALLBACK[key];
    }

    /** The build id of the server, or null (not signed in, server down, slow, odd answer). */
    async function readBuild() {
        const abort = typeof AbortController === 'function' ? new AbortController() : null;
        const timer = abort ? setTimeout(() => abort.abort(), VERSION_TIMEOUT_MS) : null;
        try {
            const res = await fetch(VERSION_URL, { cache: 'no-store', credentials: 'same-origin', signal: abort ? abort.signal : undefined });
            if (!res.ok) return null;
            const data = await res.json();
            const build = data && typeof data.build === 'string' ? data.build : '';
            state.build = BUILD_RE.test(build) ? build : null;
        } catch (e) {
            state.build = null;
        } finally {
            if (timer) clearTimeout(timer);
        }
        return state.build;
    }

    /** `path` tied to the build the page started with (unchanged when it is not known). */
    function src(path) {
        return state.build ? `${path}?v=${encodeURIComponent(state.build)}` : path;
    }

    function failed(what) {
        if (state.loading) state.problems.push(String(what));
    }

    // an error thrown by a script of this server while the app starts (not by a browser extension)
    function onError(event) {
        const file = String((event && event.filename) || '');
        const origin = String((window.location && window.location.origin) || '');
        if (origin && file.startsWith(origin + '/')) failed(file.slice(origin.length));
    }

    function reload() {
        window.location.reload();
    }

    // without its stylesheet the bar would sit below the page: then it is placed by hand
    function keepInView(bar) {
        const style = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(bar) : null;
        if (style && style.position === 'fixed') return;
        Object.assign(bar.style, { position: 'fixed', left: '16px', right: '16px', bottom: '16px', zIndex: '99990', padding: '10px 16px', background: '#0f172a', color: '#f8fafc' });
    }

    function showBar() {
        let bar = document.getElementById(BAR_ID);
        if (!bar) {
            bar = document.createElement('div');
            bar.id = BAR_ID;
            bar.className = 'build-update-bar';
            const title = document.createElement('span');
            title.className = 'build-update-text';
            const hint = document.createElement('span');
            hint.className = 'build-update-hint';
            hint.id = `${BAR_ID}-hint`;
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'btn btn-primary build-update-reload';
            button.textContent = text('common.build_update.reload');
            button.addEventListener('click', reload);
            bar.append(title, hint, button);
            document.body.appendChild(bar);
        }
        bar.setAttribute('role', 'alert');
        const title = bar.querySelector('.build-update-text');
        if (title) title.textContent = text('common.build_update.shell_failed');
        bar.hidden = false;
        keepInView(bar);
        return bar;
    }

    /** The modules have loaded and the app has started: the bar when something went wrong. */
    function finish() {
        state.loading = false;
        window.removeEventListener('error', onError);
        if (!state.problems.length) return false;
        console.error('Omnia did not load completely:', state.problems.join(', '));
        showBar();
        return true;
    }

    window.addEventListener('error', onError);

    window.Omnia = window.Omnia || {};
    window.Omnia.boot = {
        readBuild,
        src,
        failed,
        finish,
        reload,
        get build() { return state.build; },
        get problems() { return state.problems.slice(); }
    };
})(window);
