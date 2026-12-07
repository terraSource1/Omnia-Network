// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Page theme, set before the stylesheets load so nothing flashes.
// The choice (light | dark | system) is kept in localStorage `omnia_theme` and, per user, on the
// server (GET/PUT /api/auth/me/theme). <html> always carries data-theme="light"|"dark".
(function() {
    var KEY = 'omnia_theme';
    var CHOICES = ['light', 'dark', 'system'];
    var query = null;
    try { query = window.matchMedia('(prefers-color-scheme: dark)'); } catch (e) { /* no media queries */ }

    function choice() {
        try {
            var raw = localStorage.getItem(KEY);
            if (CHOICES.indexOf(raw) !== -1) return raw;
        } catch (e) { /* storage blocked */ }
        return 'system';
    }

    function resolved(pref) {
        if (pref === 'system') return query && query.matches ? 'dark' : 'light';
        return pref;
    }

    function apply() {
        var root = document.documentElement;
        // login.html and invite.html are dark by design in both themes (data-theme-lock="light":
        // they are built on the light palette tokens, with their own dark surfaces)
        var lock = root.getAttribute('data-theme-lock');
        var theme = lock === 'light' || lock === 'dark' ? lock : resolved(choice());
        root.setAttribute('data-theme', theme);
        if (lock) theme = 'dark';
        root.style.colorScheme = theme;
        var meta = document.querySelector('meta[name="color-scheme"]');
        if (!meta && document.head) {
            meta = document.createElement('meta');
            meta.setAttribute('name', 'color-scheme');
            document.head.appendChild(meta);
        }
        if (meta) meta.setAttribute('content', theme);
    }

    // pref: one of CHOICES (anything else counts as 'system'); applied at once
    function set(pref) {
        var value = CHOICES.indexOf(pref) !== -1 ? pref : 'system';
        try { localStorage.setItem(KEY, value); } catch (e) { /* storage blocked */ }
        apply();
        return value;
    }

    // first module of the page: it creates the Omnia namespace the app modules extend later
    window.Omnia = window.Omnia || {};
    window.Omnia.theme = { get: choice, set: set, apply: apply, CHOICES: CHOICES };

    apply();
    if (query) {
        var follow = function() { if (choice() === 'system') apply(); };
        if (query.addEventListener) query.addEventListener('change', follow);
        else if (query.addListener) query.addListener(follow);
    }
})();
