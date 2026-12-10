// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// First-run wizard, last two steps (ADR 0001, section 10): "existing security stack" and "outbound
// consent". The setup page (login.html) has no session yet, so these steps come right after it, in
// the app, with the session the setup opened: setup_rescue_key.js leaves the flag
// `omnia_first_run_wizard` in localStorage, the first home view (setup_home.js) calls maybeOpen().
// Each step uses the panels of neighbour_panels.js; a step whose endpoint is missing (404) is
// skipped, "Decide later" leaves the default (nothing allowed). The flag is removed when it opens.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const FLAG = 'omnia_first_run_wizard';
    const STEPS = ['stack', 'egress'];

    let overlay = null;

    function flagSet() {
        try { return localStorage.getItem(FLAG) === '1'; } catch (e) { return false; }
    }

    function clearFlag() {
        try { localStorage.removeItem(FLAG); } catch (e) { /* nothing stored */ }
    }

    function close() {
        if (overlay) overlay.remove();
        overlay = null;
    }

    function shell() {
        const node = document.createElement('div');
        node.className = 'neighbour-wizard-overlay';
        node.setAttribute('role', 'dialog');
        node.setAttribute('aria-modal', 'true');
        node.innerHTML = `<div class="neighbour-wizard">
                <h3></h3>
                <p class="neighbour-wizard-step"></p>
                <div class="neighbour-wizard-body"></div>
                <div class="neighbour-wizard-foot">
                    <button type="button" class="btn btn-ghost btn-sm" data-neighbour-later></button>
                </div>
            </div>`;
        node.querySelector('h3').textContent = t('neighbour.wizard.title');
        node.querySelector('[data-neighbour-later]').textContent = t('neighbour.wizard.later');
        return node;
    }

    async function showStep(index) {
        if (!overlay) return;
        if (index >= STEPS.length) return close();
        const panels = Omnia.neighbour;
        const body = overlay.querySelector('.neighbour-wizard-body');
        overlay.querySelector('.neighbour-wizard-step').textContent = t('neighbour.wizard.step', { n: index + 1, total: STEPS.length });
        const next = () => showStep(index + 1);
        overlay.querySelector('[data-neighbour-later]').onclick = next;
        const opts = { continueLabel: true, onSaved: next };
        const result = await (STEPS[index] === 'stack' ? panels.mountStack(body, opts) : panels.mountEgress(body, opts));
        // this build has no such endpoint: nothing to ask, go on
        if (result === 'unavailable') next();
    }

    // Opens once after the first setup, for an Administrator
    async function maybeOpen() {
        if (overlay || !flagSet() || !Omnia.neighbour) return false;
        if (typeof window.canDo === 'function' && !window.canDo('admin')) return false;
        clearFlag();
        overlay = shell();
        document.body.appendChild(overlay);
        await showStep(0);
        return true;
    }

    Omnia.neighbourWizard = { maybeOpen, close, FLAG };
})(window);
