// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - First-run setup, step 1: the language (session 20a).
// Five buttons with the languages' own names; the browser's language (navigator.languages, first
// match on the two-letter code) is preselected, English when none of the five matches. The step's own
// texts are always English (nobody has chosen a language yet); the buttons keep the endonyms. One
// click, or Enter on the focused button, chooses. Loaded by js/setup_and_recovery.js before the wizard is
// drawn; no window global of its own: it joins OmniaSetupRecovery.
// API: OmniaSetupRecovery.languageStep = { LANGUAGES, preferred(languages), render(card, selected, onChoose) }

(function () {
    // endonyms: each language under its own name, whatever the page language
    const LANGUAGES = [['it', 'Italiano'], ['de', 'Deutsch'], ['en', 'English'], ['fr', 'Français'], ['es', 'Español']];
    const FALLBACK = 'en';

    function esc(value) {
        return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' })[c]);
    }

    // The first browser language among the five, else English
    function preferred(languages) {
        for (const raw of languages || []) {
            const code = String(raw || '').slice(0, 2).toLowerCase();
            if (LANGUAGES.some(([lang]) => lang === code)) return code;
        }
        return FALLBACK;
    }

    // English texts for this step, whatever the page language (loaded once if the page is in another)
    const STEP_LANG = 'en';
    let english = null;

    function englishDictionary() {
        const loaded = (window.omniaLocales || {})[STEP_LANG];
        if (loaded) return Promise.resolve(loaded);
        if (!english) {
            english = fetch(`js/locales/${STEP_LANG}.json`, { cache: 'no-cache' })
                .then(res => (res.ok ? res.json() : {}))
                .catch(() => ({}));
        }
        return english;
    }

    function text(dict, key) {
        if (dict && Object.prototype.hasOwnProperty.call(dict, key)) return String(dict[key]);
        return window.OmniaLoginI18n ? window.OmniaLoginI18n.t(key) : key;
    }

    function markup(selected, dict) {
        const buttons = LANGUAGES.map(([lang, name]) => {
            const chosen = lang === selected;
            return `<button type="button" id="setup-lang-${esc(lang)}" lang="${esc(lang)}" class="setup-lang-option${chosen ? ' is-selected' : ''}"
                aria-pressed="${chosen}">${esc(name)}</button>`;
        }).join('');
        return `
            <div class="setup-wizard-head">
                <span class="setup-wizard-icon">🌐</span>
                <h2>${esc(text(dict, 'setup.language.title'))}</h2>
                <p>${esc(text(dict, 'setup.language.prompt'))}</p>
            </div>
            <div class="setup-lang-grid" role="group" aria-label="${esc(text(dict, 'setup.language.title'))}">${buttons}</div>
            <p class="setup-hint setup-lang-later">${esc(text(dict, 'setup.language.later_hint'))}</p>`;
    }

    // Draws the step in `card`; onChoose(lang) runs on a click (Enter on a focused button clicks it)
    async function render(card, selected, onChoose) {
        card.innerHTML = markup(selected, await englishDictionary());
        LANGUAGES.forEach(([lang]) => {
            document.getElementById(`setup-lang-${lang}`).addEventListener('click', () => onChoose(lang));
        });
        const focused = document.getElementById(`setup-lang-${selected}`);
        if (focused && typeof focused.focus === 'function') focused.focus();
    }

    window.OmniaSetupRecovery.languageStep = { LANGUAGES: LANGUAGES.map(([lang]) => lang), preferred, render };
})();
