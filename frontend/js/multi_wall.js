// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// "Control wall" (session 20b-win): one window shows the chosen pages in turn, full screen.
// - Pages: the left menu's entries this user may open (Omnia.nav.menuItems() filtered by
//   Omnia.access.canOpenView, as the sidebar is); each one is checked again when it is shown, and
//   the router still refuses a view outside the user's role.
// - Every N seconds (default 30, 10–600) the next page; pause / resume; Esc or leaving full
//   screen ends it. A hidden window does not rotate (the pages pause their own refresh as today).
// - Full screen is asked on the "Start" click (the Fullscreen API needs a user action); refused,
//   the wall runs in the window. The chosen pages and the time are remembered in localStorage.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const KEY = 'omnia_wall';
    const DEFAULT_SECONDS = 30;
    const MIN_SECONDS = 10;
    const MAX_SECONDS = 600;
    const MAX_PAGES = 30;
    const BAR_ID = 'omnia-wall-bar';

    const state = { pages: [], seconds: DEFAULT_SECONDS, index: 0, running: false, paused: false, timer: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));

    function canOpen(view) {
        return typeof Omnia.access.canOpenView !== 'function' || Omnia.access.canOpenView(view);
    }

    // [{ view, title, label }] the user may open
    function available() {
        let items = [];
        try {
            items = Omnia.nav && typeof Omnia.nav.menuItems === 'function' ? Omnia.nav.menuItems() : [];
        } catch (e) {
            items = [];
        }
        return items.filter(i => i && i.visible && typeof i.action === 'string' && canOpen(i.action))
            .map(i => ({ view: i.action, title: String(i.title || i.label || i.action), label: String(i.label || i.action) }));
    }

    function seconds(value) {
        const n = Math.round(Number(value));
        return Number.isFinite(n) ? Math.min(MAX_SECONDS, Math.max(MIN_SECONDS, n)) : DEFAULT_SECONDS;
    }

    function saved() {
        try {
            const raw = JSON.parse(window.localStorage.getItem(KEY) || '{}');
            const views = Array.isArray(raw && raw.views) ? raw.views.filter(v => typeof v === 'string').slice(0, MAX_PAGES) : [];
            return { views, seconds: seconds(raw && raw.seconds) };
        } catch (e) {
            return { views: [], seconds: DEFAULT_SECONDS };
        }
    }

    function save(views, secs) {
        try {
            window.localStorage.setItem(KEY, JSON.stringify({ views, seconds: secs }));
        } catch (e) { /* a comfort only */ }
    }

    // ---- the choice --------------------------------------------------------------------------------
    function open() {
        const area = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!area || !overlay) return;
        const pages = available();
        const prev = saved();
        const chosen = prev.views.length ? prev.views : pages.slice(0, 3).map(p => p.view);
        const list = pages.map(p => `<label class="omnia-wall-page"><input type="checkbox" name="omnia-wall-page" value="${esc(p.view)}" ${chosen.includes(p.view) ? 'checked' : ''}> ${esc(p.label)}</label>`).join('');
        area.innerHTML = `<div class="omnia-wall-dialog">
                <h2>${esc(t('multi_wall.title'))}</h2>
                <p class="omnia-wall-help">${esc(t('multi_wall.help'))}</p>
                <fieldset class="omnia-wall-pages"><legend>${esc(t('multi_wall.pages'))}</legend>${list || esc(t('multi_wall.no_pages'))}</fieldset>
                <label class="omnia-wall-seconds">${esc(t('multi_wall.seconds'))}
                    <input type="number" id="omnia-wall-seconds" min="${MIN_SECONDS}" max="${MAX_SECONDS}" step="5" value="${esc(prev.seconds)}"></label>
                <div class="omnia-wall-actions">
                    <button type="button" class="btn" data-on-click="closeModal">${esc(t('multi_wall.cancel'))}</button>
                    <button type="button" class="btn btn-primary" data-on-click="Omnia.multiWall.start">${esc(t('multi_wall.start'))}</button>
                </div>
            </div>`;
        overlay.style.display = 'flex';
    }

    // ---- running -----------------------------------------------------------------------------------
    function renderBar() {
        let bar = document.getElementById(BAR_ID);
        if (!state.running) {
            if (bar && bar.parentNode) bar.parentNode.removeChild(bar);
            return;
        }
        if (!bar) {
            bar = document.createElement('div');
            bar.id = BAR_ID;
            bar.className = 'omnia-wall-bar';
            bar.setAttribute('role', 'toolbar');
            document.body.appendChild(bar);
        }
        bar.setAttribute('aria-label', t('multi_wall.title'));
        const page = state.pages[state.index] || {};
        const toggle = state.paused
            ? `<button type="button" class="btn" data-on-click="Omnia.multiWall.resume">${esc(t('multi_wall.resume'))}</button>`
            : `<button type="button" class="btn" data-on-click="Omnia.multiWall.pause">${esc(t('multi_wall.pause'))}</button>`;
        bar.innerHTML = `<span class="omnia-wall-now">${esc(t('multi_wall.now', { n: state.index + 1, total: state.pages.length, page: page.label || '' }))}</span>
            ${toggle}
            <button type="button" class="btn" data-on-click="Omnia.multiWall.stop">✕ ${esc(t('multi_wall.exit'))}</button>`;
    }

    function show(index) {
        state.index = index;
        const page = state.pages[index];
        if (page && canOpen(page.view) && typeof window.loadView === 'function') window.loadView(page.view, page.title);
        renderBar();
    }

    // one step of the rotation: none while paused or while the window is hidden
    function tick() {
        if (!state.running || state.paused || (typeof document !== 'undefined' && document.hidden)) return;
        show((state.index + 1) % state.pages.length);
    }

    function start() {
        const area = document.getElementById('modal-content-area');
        const boxes = area ? Array.from(area.querySelectorAll('input[name="omnia-wall-page"]')) : [];
        const allowed = available();
        const views = boxes.filter(b => b.checked).map(b => String(b.value));
        const pages = allowed.filter(p => views.includes(p.view)).slice(0, MAX_PAGES);
        if (!pages.length) {
            if (typeof window.showToast === 'function') window.showToast(t('multi_wall.choose_pages'), 'warning', 4000);
            return;
        }
        const input = area.querySelector('#omnia-wall-seconds');
        const secs = seconds(input ? input.value : DEFAULT_SECONDS);
        save(pages.map(p => p.view), secs);
        if (typeof window.closeModal === 'function') window.closeModal();
        const root = document.documentElement;
        if (root && typeof root.requestFullscreen === 'function' && !document.fullscreenElement) {
            Promise.resolve(root.requestFullscreen()).catch(() => { /* refused: the wall runs in the window */ });
        }
        clearInterval(state.timer);
        Object.assign(state, { pages, seconds: secs, running: true, paused: false });
        document.body.classList.add('omnia-wall-mode');
        show(0);
        state.timer = setInterval(tick, secs * 1000);
    }

    function pause() {
        if (!state.running) return;
        state.paused = true;
        renderBar();
    }

    function resume() {
        if (!state.running) return;
        state.paused = false;
        renderBar();
    }

    function stop() {
        if (!state.running) return;
        clearInterval(state.timer);
        state.timer = null;
        state.running = false;
        state.paused = false;
        document.body.classList.remove('omnia-wall-mode');
        renderBar();
        if (document.fullscreenElement && typeof document.exitFullscreen === 'function') {
            Promise.resolve(document.exitFullscreen()).catch(() => {});
        }
    }

    // Esc ends the wall; in full screen the browser takes Esc to leave full screen, which ends it too
    document.addEventListener('keydown', e => {
        if (state.running && e.key === 'Escape') stop();
    });
    document.addEventListener('fullscreenchange', () => {
        if (state.running && !document.fullscreenElement) stop();
    });

    Omnia.multiWall = { open, start, pause, resume, stop, available, tick, state };
})(window);
