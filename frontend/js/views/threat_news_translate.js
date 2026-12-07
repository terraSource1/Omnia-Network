// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: "Translate" for one news item (session 11).
// The browser's built-in Translator API runs on this machine: when it exists and offers the pair,
// the title and summary are translated in the page and nothing leaves the machine. Otherwise,
// and only after a confirm dialog that says so, the text is opened in an external translator
// (a new tab, no referrer). No translation model inside Omnia.
// The output is put in the page with textContent only: feed text is attacker data.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // the language each source publishes in (`language` of the item, ISO 639-1); English by default
    const DEFAULT_SOURCE_LANG = 'en';
    const SUPPORTED = ['it', 'de', 'en', 'fr', 'es'];
    // the external translator gets at most this much text in its URL
    const EXTERNAL_MAX_CHARS = 1500;
    const EXTERNAL_BASE = 'https://translate.google.com/';

    function targetLang() {
        const lang = String(window.currentLang || 'en').slice(0, 2).toLowerCase();
        return SUPPORTED.includes(lang) ? lang : null;
    }

    function sourceLang(item) {
        const lang = String((item && item.language) || '').toLowerCase();
        return /^[a-z]{2}$/.test(lang) ? lang : DEFAULT_SOURCE_LANG;
    }

    // the UI language when the item is written in another one, else null (nothing to translate)
    function targetFor(item) {
        const lang = targetLang();
        return lang && lang !== sourceLang(item) ? lang : null;
    }

    function hasTranslatorApi() {
        return typeof self !== 'undefined' && 'Translator' in self
            && self.Translator && typeof self.Translator.create === 'function';
    }

    async function translateLocally(texts, from, lang) {
        if (!hasTranslatorApi()) return null;
        const pair = { sourceLanguage: from, targetLanguage: lang };
        if (typeof self.Translator.availability === 'function') {
            const availability = await self.Translator.availability(pair);
            if (availability === 'unavailable') return null;
        }
        const translator = await self.Translator.create(pair);
        try {
            const out = [];
            for (const text of texts) out.push(text ? await translator.translate(text) : '');
            return out;
        } finally {
            if (typeof translator.destroy === 'function') translator.destroy();
        }
    }

    function externalUrl(text, from, lang) {
        const params = new URLSearchParams({ sl: from, tl: lang, op: 'translate', text: text.slice(0, EXTERNAL_MAX_CHARS) });
        return `${EXTERNAL_BASE}?${params.toString()}`;
    }

    async function openExternal(texts, from, lang) {
        const confirmed = await window.showConfirmDialog({
            title: t('threatnews.translate.confirm_title'),
            message: t('threatnews.translate.confirm_text'),
            confirmText: t('threatnews.translate.confirm_ok'),
            variant: 'warning',
            icon: '🌐'
        });
        if (!confirmed) return false;
        window.open(externalUrl(texts.filter(Boolean).join('\n\n'), from, lang), '_blank', 'noopener,noreferrer');
        return true;
    }

    function show(outputEl, translated) {
        outputEl.replaceChildren();
        const note = document.createElement('p');
        note.className = 'tn-muted';
        note.textContent = t('threatnews.translate.local_note');
        outputEl.appendChild(note);
        translated.filter(Boolean).forEach(text => {
            const p = document.createElement('p');
            p.textContent = text;
            outputEl.appendChild(p);
        });
        outputEl.hidden = false;
    }

    // item: the news item; outputEl: where the local translation goes; button: disabled meanwhile
    async function translate(item, outputEl, button) {
        const lang = targetFor(item);
        if (!item || !outputEl || !lang) return;
        const from = sourceLang(item);
        const texts = [String(item.title || ''), String(item.summary || '')];
        if (button) button.disabled = true;
        try {
            let translated = null;
            try {
                translated = await translateLocally(texts, from, lang);
            } catch (e) {
                console.debug('Local translation not available', e);
            }
            if (translated) show(outputEl, translated);
            else await openExternal(texts, from, lang);
        } finally {
            if (button) button.disabled = false;
        }
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.translator = { translate, targetFor, hasTranslatorApi };
})(window);
