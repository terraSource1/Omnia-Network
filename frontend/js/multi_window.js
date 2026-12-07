// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia on several monitors (session 20b-win): windows of the same browser and the same session.
// - "Open this page in another window": `index.html#view/<view>`; the new window starts on that
//   page (the hash is read once here, before the app opens its start page, then removed). Same
//   cookie, so no new login. A view outside the user's areas or role still shows the router's refusal.
// - Sync over BroadcastChannel (feature-detected; nothing happens without it): logout, session
//   expiry and language only. A message carries its type and, for the language, the language
//   code: never a token, a user, a page's data. Received messages are checked against fixed lists.
// - Each window remembers its page, size and position in localStorage (comfort only, every access
//   in try/catch, at most MAX_WINDOWS, older than MAX_AGE_MS forgotten); "Restore my windows"
//   opens again the ones that are closed (a browser may allow only one new window per click).
// - The app has no theme switch: there is no theme event to send.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const CHANNEL = 'omnia-multi-window';
    const EVENTS = ['logout', 'expired', 'language'];
    const LANGS = ['it', 'de', 'en', 'fr', 'es'];
    const STORE_KEY = 'omnia_windows';
    const NAME_PREFIX = 'omnia-win-';
    const NAME_RE = /^omnia-win-[a-z0-9]{6,24}$/;
    const VIEW_RE = /^[a-z0-9-]{1,40}$/;
    const HASH_RE = /^#view\/([a-z0-9-]{1,40})$/;
    const MAX_WINDOWS = 8;
    const MAX_AGE_MS = 30 * 24 * 3600 * 1000;
    const SAVE_MS = 5000;
    const MIN_SIZE = 320;
    const MAX_COORD = 20000;
    const TOAST_MS = 5000;

    const state = { channel: null, leaving: false, timer: null };

    function toast(key, params, type) {
        if (typeof window.showToast === 'function') window.showToast(t(key, params || {}), type || 'info', TOAST_MS);
    }

    function randomId() {
        try {
            const bytes = new Uint8Array(8);
            window.crypto.getRandomValues(bytes);
            return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
        } catch (e) {
            return Math.random().toString(36).slice(2, 14).padEnd(8, '0');
        }
    }

    // window.name survives reloads of this window and is not copied to the windows it opens
    function windowId() {
        if (!NAME_RE.test(String(window.name || ''))) window.name = NAME_PREFIX + randomId();
        return window.name;
    }

    // ---- remembered windows ------------------------------------------------------------------------
    const int = (v, min, max) => {
        const n = Math.round(Number(v));
        return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : null;
    };

    function cleanEntry(e) {
        if (!e || typeof e !== 'object') return null;
        const at = Number(e.at);
        if (!Number.isFinite(at)) return null;
        return {
            view: VIEW_RE.test(String(e.view || '')) ? String(e.view) : '',
            x: int(e.x, -MAX_COORD, MAX_COORD), y: int(e.y, -MAX_COORD, MAX_COORD),
            w: int(e.w, MIN_SIZE, MAX_COORD), h: int(e.h, MIN_SIZE, MAX_COORD),
            at, closedAt: Number.isFinite(Number(e.closedAt)) && e.closedAt !== null ? Number(e.closedAt) : null
        };
    }

    function readAll() {
        try {
            const raw = JSON.parse(window.localStorage.getItem(STORE_KEY) || '{}');
            if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
            const out = {};
            Object.keys(raw).filter(id => NAME_RE.test(id)).forEach(id => {
                const e = cleanEntry(raw[id]);
                if (e) out[id] = e;
            });
            return out;
        } catch (e) {
            return {};
        }
    }

    // The newest MAX_WINDOWS entries younger than MAX_AGE_MS
    function prune(map, now) {
        const kept = Object.entries(map).filter(([, e]) => now - e.at < MAX_AGE_MS).sort((a, b) => b[1].at - a[1].at).slice(0, MAX_WINDOWS);
        return Object.fromEntries(kept);
    }

    function writeAll(map) {
        try {
            window.localStorage.setItem(STORE_KEY, JSON.stringify(prune(map, Date.now())));
        } catch (e) { /* storage full or blocked: positions are a comfort only */ }
    }

    function remember(closed) {
        const map = readAll();
        const id = windowId();
        const view = VIEW_RE.test(String(window.currentActiveView || '')) ? window.currentActiveView : (map[id] && map[id].view) || '';
        const now = Date.now();
        map[id] = cleanEntry({ view, x: window.screenX, y: window.screenY, w: window.outerWidth, h: window.outerHeight, at: now, closedAt: closed ? now : null });
        writeAll(map);
    }

    // ---- opening windows ---------------------------------------------------------------------------
    function features(e) {
        const screen = window.screen || {};
        const w = (e && e.w) || Math.min(screen.availWidth || 1400, 1400);
        const h = (e && e.h) || Math.min(screen.availHeight || 900, 900);
        const x = e && e.x !== null && e.x !== undefined ? e.x : (Number(window.screenX) || 0) + 30;
        const y = e && e.y !== null && e.y !== undefined ? e.y : (Number(window.screenY) || 0) + 30;
        return `width=${w},height=${h},left=${x},top=${y},resizable=yes,scrollbars=yes`;
    }

    function urlFor(view) {
        return VIEW_RE.test(String(view || '')) ? `index.html#view/${view}` : 'index.html';
    }

    function openWindow(view, entry, name) {
        let win = null;
        try {
            win = window.open(urlFor(view), name || NAME_PREFIX + randomId(), features(entry));
        } catch (e) {
            win = null;
        }
        if (win && typeof win.focus === 'function') win.focus();
        return !!win;
    }

    // "Open this page in another window"
    function openCurrent() {
        if (!openWindow(window.currentActiveView, null)) toast('multi_window.popup_blocked', null, 'warning');
    }

    // "Restore my windows": the remembered windows that are closed now, oldest first
    function restore() {
        const mine = windowId();
        const closed = Object.entries(readAll()).filter(([id, e]) => id !== mine && e.closedAt !== null).sort((a, b) => a[1].at - b[1].at);
        if (!closed.length) {
            toast('multi_window.nothing_to_restore');
            return 0;
        }
        let opened = 0;
        for (const [id, e] of closed) {
            if (openWindow(e.view, e, id)) opened += 1;
        }
        if (opened < closed.length) toast('multi_window.restore_blocked', { opened, total: closed.length }, 'warning');
        else toast('multi_window.restored', { n: opened }, 'success');
        return opened;
    }

    // ---- the start page of a new window ------------------------------------------------------------
    function titleOf(view) {
        try {
            const items = Omnia.nav && typeof Omnia.nav.menuItems === 'function' ? Omnia.nav.menuItems() : [];
            const item = items.find(i => i.action === view || i.key === view);
            return item ? String(item.title || item.label || '') : '';
        } catch (e) {
            return '';
        }
    }

    // `#view/<view>` once: removed from the address bar, the view handed to the app's start
    function takeHash() {
        const m = HASH_RE.exec(String(window.location.hash || ''));
        if (!m) return null;
        try {
            if (window.history && typeof window.history.replaceState === 'function') {
                window.history.replaceState(null, '', window.location.pathname + window.location.search);
            }
        } catch (e) { /* the hash stays: harmless */ }
        return m[1];
    }

    function startOn(view) {
        try {
            window.sessionStorage.setItem('omnia_active_view', view);
            window.sessionStorage.setItem('omnia_active_view_login', window.localStorage.getItem('omnia_login_timestamp') || '');
            const title = titleOf(view);
            if (title) window.sessionStorage.setItem('omnia_active_title', title);
            else window.sessionStorage.removeItem('omnia_active_title');
        } catch (e) { /* storage blocked: the window opens on the start page */ }
    }

    // ---- sync between windows ----------------------------------------------------------------------
    function announce(type, lang) {
        if (!state.channel || !EVENTS.includes(type)) return;
        const message = { type };
        if (type === 'language') {
            if (!LANGS.includes(lang)) return;
            message.lang = lang;
        }
        try {
            state.channel.postMessage(message);
        } catch (e) { /* channel closed */ }
    }

    // This window follows another one to the login page, without announcing it again
    function leave(url) {
        if (state.leaving) return;
        state.leaving = true;
        try {
            window.localStorage.removeItem('omnia_user');
            window.localStorage.removeItem('omnia_login_timestamp');
        } catch (e) { /* the login page checks again */ }
        window.location.href = url;
    }

    function onMessage(data) {
        if (!data || typeof data !== 'object' || !EVENTS.includes(data.type)) return;
        if (data.type === 'logout') leave('login.html');
        else if (data.type === 'expired') leave('login.html?expired=1');
        // the language is already in the shared localStorage and saved to the account by the sender
        else if (data.type === 'language' && LANGS.includes(data.lang)) window.location.reload();
    }

    function wrap(name, before) {
        const original = window[name];
        if (typeof original !== 'function' || original.omniaMultiWindow) return;
        const wrapped = function() {
            before.apply(this, arguments);
            return original.apply(this, arguments);
        };
        wrapped.omniaMultiWindow = true;
        window[name] = wrapped;
    }

    function init() {
        windowId();
        if (typeof window.BroadcastChannel === 'function') {
            try {
                state.channel = new window.BroadcastChannel(CHANNEL);
                state.channel.onmessage = event => onMessage(event && event.data);
            } catch (e) {
                state.channel = null;
            }
        }
        wrap('logout', () => announce('logout'));
        // app.js points changeLanguage / changeSystemLanguage at this one after every module loaded
        wrap('omniaChangeLanguage', lang => {
            const code = String(lang || '').toLowerCase().slice(0, 2);
            announce('language', LANGS.includes(code) ? code : 'it');
        });
        const view = takeHash();
        if (view) startOn(view);
        window.addEventListener('hashchange', () => {
            const next = takeHash();
            if (next && typeof window.loadView === 'function') window.loadView(next, titleOf(next));
        });
        window.addEventListener('pagehide', () => remember(true));
        state.timer = setInterval(() => remember(false), SAVE_MS);
    }

    Omnia.multiWindow = { openCurrent, restore, announce, onMessage, remember, readAll, urlFor, state };
    init();
})(window);
