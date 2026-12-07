// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Page language, set before anything renders (was inline in index.html)
(function() {
    try {
        var urlParams = new URLSearchParams(window.location.search);
        var urlLang = urlParams.get('lang');
        var raw = (urlLang || localStorage.getItem('omnia_lang') || localStorage.getItem('omnia_language') || navigator.language || 'it').toLowerCase();
        var valid = ['de', 'en', 'fr', 'es', 'it'].find(function(l) { return raw.startsWith(l); }) || 'it';
        document.documentElement.lang = valid;
        window.currentLang = valid;
        if (urlLang) {
            localStorage.setItem('omnia_lang', valid);
            localStorage.setItem('omnia_language', valid);
        }
    } catch(e) {}
})();
