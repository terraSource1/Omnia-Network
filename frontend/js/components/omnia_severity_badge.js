// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - <omnia-severity-badge>: Omnia's first standard Web Component (session 19b)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Usage: <omnia-severity-badge level="critical|high|medium|low|info" kev></omnia-severity-badge>
// - `level`: the severity; anything else is shown as `info`. `kev`: already exploited (CISA KEV),
//   adds the "already exploited" mark.
// - Light DOM, no Shadow DOM and no inline style: the look is in css/omnia_severity_badge.css,
//   keyed on `data-level` (set here from the checked level), so CSP `style-src` is unchanged.
// - Texts go through i18n (`vuln.severity.*`, `vuln.kev`); they are set with textContent, never
//   as HTML. The element re-renders when `level` or `kev` changes.
// The other severity badge copies (vuln_detail.js and others) stay as they are for now.

(function(window) {
    'use strict';

    const TAG = 'omnia-severity-badge';
    const LABEL_KEYS = {
        critical: 'vuln.severity.critical',
        high: 'vuln.severity.high',
        medium: 'vuln.severity.medium',
        low: 'vuln.severity.low',
        info: 'vuln.severity.info'
    };

    function text(key) {
        return typeof window.t === 'function' ? window.t(key) : key;
    }

    // The level as shown: one of LABEL_KEYS, `info` for anything else
    function levelOf(raw) {
        const level = String(raw || '').trim().toLowerCase();
        return Object.prototype.hasOwnProperty.call(LABEL_KEYS, level) ? level : 'info';
    }

    if (!window.customElements || typeof window.HTMLElement !== 'function') return;

    class OmniaSeverityBadge extends window.HTMLElement {
        static get observedAttributes() {
            return ['level', 'kev'];
        }

        connectedCallback() {
            this.render();
        }

        attributeChangedCallback() {
            if (this.isConnected) this.render();
        }

        render() {
            const level = levelOf(this.getAttribute('level'));
            if (this.dataset.level !== level) this.dataset.level = level;
            const label = document.createElement('span');
            label.className = 'omnia-severity-badge-label';
            label.textContent = text(LABEL_KEYS[level]);
            const parts = [label];
            if (this.hasAttribute('kev')) {
                const kev = document.createElement('span');
                kev.className = 'omnia-severity-badge-kev';
                kev.textContent = text('vuln.kev');
                kev.title = text('vuln.kev_help');
                parts.push(kev);
            }
            this.replaceChildren(...parts);
        }
    }

    if (!window.customElements.get(TAG)) window.customElements.define(TAG, OmniaSeverityBadge);

    Omnia.components = Omnia.components || {};
    Omnia.components.severityBadge = { levelOf };
})(window);
