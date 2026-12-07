// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - the open page follows a go-live (session 20a-ssh).
// GET /api/system/version answers {version, build}; `build` changes when the binary or the served
// frontend changes and stays the same across a plain restart (backend/src/build_id.rs). The page
// starts from the build its modules were loaded with (boot_guard.js) and reads it again every 60 s
// and right after the WebSocket reconnects (fleet_monitor_ws.js). When it differs, a bar "Omnia has been updated - Reload" appears at the bottom of the window. After
// ~10 s the page reloads by itself, but only when no dialog is open, no field has the focus and
// nothing the user typed is still on screen; otherwise it waits for the button. At most one
// automatic reload per build id (sessionStorage), so it can never loop.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const VERSION_URL = '/api/system/version';
    const POLL_MS = 60000;
    const AUTO_RELOAD_MS = 10000;
    const RELOADED_KEY = 'omnia_build_auto_reloaded';
    const BAR_ID = 'omnia-build-update-bar';
    // dialogs, modals and drawers of the app (the 3D view's HUD overlay is always on: not listed)
    const OPEN_SURFACES = [
        'dialog[open]', '[role="dialog"]', '[role="alertdialog"]', '[aria-modal="true"]', '.modal-overlay',
        '[id$="-modal"]', '[id$="-drawer"]', '[id$="-dialog-overlay"]', '[id$="-palette-overlay"]', '[id$="-tour-overlay"]'
    ].join(', ');
    const EDITABLE = 'input, textarea, select, [contenteditable=""], [contenteditable="true"]';

    const state = { started: false, known: null, shown: null, autoTimer: null };
    // fields the user typed into or changed (input/change events): values set by code never count
    const edited = new Set();

    function onUserEdit(event) {
        const target = event && event.target;
        if (target && target.nodeType === 1) edited.add(target);
    }

    function differsFromDefault(el) {
        const tag = String(el.tagName || '').toLowerCase();
        if (tag === 'select') return Array.from(el.options || []).some(o => o.selected !== o.defaultSelected);
        if (tag === 'input' && (el.type === 'checkbox' || el.type === 'radio')) return el.checked !== el.defaultChecked;
        if (tag === 'input' || tag === 'textarea') return el.value !== el.defaultValue;
        // an editor (contenteditable) the user typed into
        return true;
    }

    // something typed by the user is still in the page (fields of a closed view are forgotten)
    function hasUnsavedEdits() {
        let dirty = false;
        for (const el of Array.from(edited)) {
            if (!el.isConnected) edited.delete(el);
            else if (differsFromDefault(el)) dirty = true;
        }
        return dirty;
    }

    function isShown(el) {
        if (!el || !el.isConnected || el.hidden) return false;
        if (typeof el.getClientRects === 'function' && el.getClientRects().length === 0) return false;
        const style = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(el) : null;
        return !style || (style.display !== 'none' && style.visibility !== 'hidden');
    }

    function hasOpenSurface() {
        return Array.from(document.querySelectorAll(OPEN_SURFACES)).some(isShown);
    }

    function fieldHasFocus() {
        const active = document.activeElement;
        return !!(active && active !== document.body && typeof active.matches === 'function' && active.matches(EDITABLE));
    }

    // true when a reload loses nothing: no dialog, no focused field, nothing typed on screen
    function isPageIdle() {
        return !fieldHasFocus() && !hasOpenSurface() && !hasUnsavedEdits();
    }

    function alreadyAutoReloaded(build) {
        try {
            return window.sessionStorage.getItem(RELOADED_KEY) === build;
        } catch (e) {
            return true;
        }
    }

    // false when it cannot be remembered: then the page never reloads by itself
    function rememberAutoReload(build) {
        try {
            window.sessionStorage.setItem(RELOADED_KEY, build);
            return window.sessionStorage.getItem(RELOADED_KEY) === build;
        } catch (e) {
            return false;
        }
    }

    function reloadNow() {
        window.location.reload();
    }

    function setHint(text) {
        const hint = document.getElementById(`${BAR_ID}-hint`);
        if (hint) hint.textContent = text;
    }

    function buildBar() {
        const bar = document.createElement('div');
        bar.id = BAR_ID;
        bar.className = 'build-update-bar';
        bar.setAttribute('role', 'status');
        bar.setAttribute('aria-live', 'polite');
        const text = document.createElement('span');
        text.className = 'build-update-text';
        text.textContent = t('common.build_update.title');
        const hint = document.createElement('span');
        hint.className = 'build-update-hint';
        hint.id = `${BAR_ID}-hint`;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-primary build-update-reload';
        button.textContent = t('common.build_update.reload');
        button.addEventListener('click', reloadNow);
        bar.append(text, hint, button);
        document.body.appendChild(bar);
        return bar;
    }

    function hideBar() {
        const bar = document.getElementById(BAR_ID);
        if (bar) bar.hidden = true;
        if (state.autoTimer) clearTimeout(state.autoTimer);
        state.autoTimer = null;
        state.shown = null;
    }

    function autoReload(build) {
        state.autoTimer = null;
        if (state.shown !== build) return;
        if (!alreadyAutoReloaded(build) && isPageIdle() && rememberAutoReload(build)) {
            reloadNow();
            return;
        }
        setHint(t('common.build_update.wait'));
    }

    function showBar(build) {
        state.shown = build;
        const bar = document.getElementById(BAR_ID) || buildBar();
        bar.hidden = false;
        if (state.autoTimer) clearTimeout(state.autoTimer);
        state.autoTimer = null;
        if (alreadyAutoReloaded(build)) {
            setHint(t('common.build_update.wait'));
            return;
        }
        setHint(t('common.build_update.auto'));
        state.autoTimer = setTimeout(() => autoReload(build), AUTO_RELOAD_MS);
    }

    async function readBuild() {
        try {
            // background: polling never keeps the idle session alive
            const data = await Omnia.api.get(VERSION_URL, { orNull: true, background: true, cache: 'no-store' });
            return data && typeof data.build === 'string' && data.build ? data.build : null;
        } catch (e) {
            // server down (restarting): the next poll or the WebSocket reconnection asks again
            return null;
        }
    }

    async function check() {
        const build = await readBuild();
        if (!build) return;
        if (state.known === null) {
            state.known = build;
        } else if (build === state.known) {
            if (state.shown) hideBar();
        } else if (build !== state.shown) {
            showBar(build);
        }
    }

    // once per page, after the login (app.js), with the build the page's modules came from
    // (boot_guard.js); without it the first build read is the known one
    function start(loadedBuild) {
        if (state.started) return;
        state.started = true;
        if (typeof loadedBuild === 'string' && loadedBuild) state.known = loadedBuild;
        document.addEventListener('input', onUserEdit, true);
        document.addEventListener('change', onUserEdit, true);
        check();
        setInterval(check, POLL_MS);
    }

    Omnia.buildWatch = { start, check, isPageIdle };
})(window);
