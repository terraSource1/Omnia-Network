// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - First-run setup, step 2 (session 4j): who is this installation for? Two big cards,
// Company (a building) and Private use (a house). The choice changes what Omnia shows after the
// setup (company: full menu and first steps; private: a simpler menu and "Your home network"); a
// private installation can become a company one later. One click chooses and moves on.
// Loaded by js/setup_and_recovery.js; no window global of its own: it joins OmniaSetupRecovery.
// API: OmniaSetupRecovery.kindStep = { KINDS, render(card, selected, onChoose, onBack) }

(function () {
    // the paths of frontend/js/icons.js (Lucide), drawn here: the login page loads no icons.js
    const ICONS = {
        company: '<rect x="4" y="2" width="16" height="20" rx="2" ry="2"/><line x1="9" y1="22" x2="9" y2="18"/><line x1="15" y1="22" x2="15" y2="18"/><line x1="8" y1="6" x2="8.01" y2="6"/><line x1="12" y1="6" x2="12.01" y2="6"/><line x1="16" y1="6" x2="16.01" y2="6"/><line x1="8" y1="10" x2="8.01" y2="10"/><line x1="12" y1="10" x2="12.01" y2="10"/><line x1="16" y1="10" x2="16.01" y2="10"/><line x1="8" y1="14" x2="8.01" y2="14"/><line x1="12" y1="14" x2="12.01" y2="14"/><line x1="16" y1="14" x2="16.01" y2="14"/>',
        private: '<path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>'
    };
    // literal keys (the unused-keys check reads them)
    const TEXTS = {
        company: { name: 'setup.wizard.kind_company', hint: 'setup.wizard.kind_company_hint' },
        private: { name: 'setup.wizard.kind_private', hint: 'setup.wizard.kind_private_hint' }
    };
    const KINDS = ['company', 'private'];

    function tr(key) {
        const i18n = window.OmniaLoginI18n;
        return i18n ? i18n.t(key) : key;
    }

    function esc(value) {
        return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    function icon(kind) {
        return `<svg class="setup-kind-icon" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor"
            stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[kind]}</svg>`;
    }

    function card(kind, selected) {
        const chosen = kind === selected;
        return `<button type="button" id="setup-kind-${kind}" class="setup-kind-card${chosen ? ' is-selected' : ''}" aria-pressed="${chosen}">
                ${icon(kind)}
                <strong>${esc(tr(TEXTS[kind].name))}</strong>
                <span>${esc(tr(TEXTS[kind].hint))}</span>
            </button>`;
    }

    // Draws the step in `card`; onChoose(kind) on a click (Enter or Space on a focused card clicks it)
    function render(target, selected, onChoose, onBack) {
        target.innerHTML = `
            <div class="setup-wizard-head">
                <h2>${esc(tr('setup.wizard.kind_legend'))}</h2>
                <p>${esc(tr('setup.wizard.kind_intro'))}</p>
            </div>
            <div class="setup-kind-cards" role="group" aria-label="${esc(tr('setup.wizard.kind_legend'))}">
                ${KINDS.map(kind => card(kind, selected)).join('')}
            </div>
            <div class="setup-step-foot">
                <button type="button" id="setup-kind-back" class="btn btn-ghost">${esc(tr('setup.wizard.back'))}</button>
            </div>`;
        KINDS.forEach(kind => document.getElementById(`setup-kind-${kind}`).addEventListener('click', () => onChoose(kind)));
        document.getElementById('setup-kind-back').addEventListener('click', onBack);
        const focused = document.getElementById(`setup-kind-${selected || KINDS[0]}`);
        if (focused && typeof focused.focus === 'function') focused.focus();
    }

    window.OmniaSetupRecovery.kindStep = { KINDS, render };
})();
