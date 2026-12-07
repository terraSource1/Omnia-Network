// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Network - Show / hide what was typed in a secret field
 * Secret fields are text inputs masked by CSS (class omnia-secret, see CLAUDE.md: never password
 * inputs, so no browser offers to save them). This module gives every such field, the
 * ones already on the page and the ones views render later, an eye button that unmasks what the
 * user typed by adding the class omnia-secret-revealed. The input's type and autocomplete are
 * never touched. Secrets stored on the server never come back to the browser (fields are empty or
 * show a placeholder), so only the user's own typing can be revealed.
 *
 * The field is masked again when focus leaves the field and its button, 30 s after the last
 * reveal or keystroke, when its form is submitted, when the page is hidden and when the view
 * changes. Loaded by app.js and, on the login page, by login_password_shield.js.
 *
 * API: Omnia.secretReveal (OmniaSetupRecovery.secretReveal on the login page) =
 *      { scan(root), reveal(input), mask(input), toggle(input), maskAll() }
 */

(function (window, document) {
    'use strict';

    const SECRET = 'omnia-secret';
    const REVEALED = 'omnia-secret-revealed';
    const BUTTON = 'omnia-secret-toggle';
    const WRAP = 'omnia-secret-wrap';
    const REMASK_MS = 30000;
    const SVG_NS = 'http://www.w3.org/2000/svg';
    const FALLBACK = { 'secret_reveal.show': 'Show what you typed', 'secret_reveal.hide': 'Hide what you typed' };
    const timers = new WeakMap();

    function text(key) {
        const login = window.OmniaLoginI18n;
        const translate = login && typeof login.t === 'function' ? login.t : window.t;
        const value = typeof translate === 'function' ? translate(key) : key;
        return value && value !== key ? value : FALLBACK[key];
    }

    // Lucide-style eye / eye-off, built as nodes (no HTML strings)
    function icon(revealed) {
        const svg = document.createElementNS(SVG_NS, 'svg');
        const attrs = { viewBox: '0 0 24 24', width: '18', height: '18', fill: 'none', stroke: 'currentColor',
            'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false' };
        Object.keys(attrs).forEach(name => svg.setAttribute(name, attrs[name]));
        const shapes = [['path', { d: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z' }], ['circle', { cx: '12', cy: '12', r: '3' }]];
        if (revealed) shapes.push(['line', { x1: '3', y1: '3', x2: '21', y2: '21' }]);
        shapes.forEach(([tag, shapeAttrs]) => {
            const shape = document.createElementNS(SVG_NS, tag);
            Object.keys(shapeAttrs).forEach(name => shape.setAttribute(name, shapeAttrs[name]));
            svg.appendChild(shape);
        });
        return svg;
    }

    function paint(button, revealed) {
        const label = text(revealed ? 'secret_reveal.hide' : 'secret_reveal.show');
        button.setAttribute('aria-pressed', revealed ? 'true' : 'false');
        button.setAttribute('aria-label', label);
        button.setAttribute('title', label);
        button.replaceChildren(icon(revealed));
    }

    const wrapOf = input => (input.parentNode && input.parentNode.classList && input.parentNode.classList.contains(WRAP) ? input.parentNode : null);
    const buttonOf = input => {
        const wrap = wrapOf(input);
        return wrap ? wrap.querySelector('.' + BUTTON) : null;
    };
    const inputOf = button => (button.parentNode ? button.parentNode.querySelector('.' + SECRET) : null);

    function stopTimer(input) {
        const timer = timers.get(input);
        if (timer) clearTimeout(timer);
        timers.delete(input);
    }

    function startTimer(input) {
        stopTimer(input);
        timers.set(input, setTimeout(() => mask(input), REMASK_MS));
    }

    function mask(input) {
        stopTimer(input);
        if (!input.classList.contains(REVEALED)) return;
        input.classList.remove(REVEALED);
        const button = buttonOf(input);
        if (button) paint(button, false);
    }

    function reveal(input) {
        input.classList.add(REVEALED);
        const button = buttonOf(input);
        if (button) paint(button, true);
        startTimer(input);
    }

    function toggle(input) {
        if (input.classList.contains(REVEALED)) mask(input);
        else reveal(input);
    }

    function maskAll(root) {
        Array.from((root || document).querySelectorAll('.' + REVEALED)).forEach(mask);
    }

    // The wrapper takes the field's place in the layout: it grows in a flex row when the field did,
    // fills a flex column or grid cell as the field did, and shrinks to the field when the field
    // is narrower than its block container (measured once the field is shown).
    function fit(wrap, input) {
        if (wrap.dataset.fit || typeof window.getComputedStyle !== 'function' || !wrap.parentNode) return;
        const parent = window.getComputedStyle(wrap.parentNode);
        const display = parent.display || '';
        if (/flex/.test(display) && !/column/.test(parent.flexDirection || '')) {
            if (Number(window.getComputedStyle(input).flexGrow) > 0) wrap.classList.add(WRAP + '-grow');
        } else if (/flex|grid/.test(display)) {
            wrap.classList.add(WRAP + '-fill');
        } else if (!input.offsetWidth) {
            return;
        } else if (input.offsetWidth + 2 < wrap.clientWidth) {
            wrap.classList.add(WRAP + '-inline');
        }
        wrap.dataset.fit = '1';
    }

    function attach(input) {
        if (input.dataset.secretReveal || !input.parentNode) return;
        input.dataset.secretReveal = '1';
        const hadFocus = document.activeElement === input;
        const wrap = document.createElement('span');
        wrap.className = input.tagName === 'TEXTAREA' ? `${WRAP} ${WRAP}-area` : WRAP;
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(input);
        const button = document.createElement('button');
        button.type = 'button';
        button.className = BUTTON;
        if (input.id) button.setAttribute('aria-controls', input.id);
        paint(button, input.classList.contains(REVEALED));
        wrap.appendChild(button);
        if (hadFocus && typeof input.focus === 'function') input.focus();
        fit(wrap, input);
    }

    function scan(root) {
        const scope = root || document;
        Array.from(scope.getElementsByClassName(SECRET)).forEach(attach);
    }

    const insideWrap = (node, wrap) => !!(node && wrap && wrap.contains(node));

    document.addEventListener('click', event => {
        const button = event.target && event.target.closest ? event.target.closest('.' + BUTTON) : null;
        const input = button && inputOf(button);
        if (input) toggle(input);
    });
    // a click on the button keeps the caret in the field (no blur, which would mask it)
    document.addEventListener('mousedown', event => {
        if (event.target && event.target.closest && event.target.closest('.' + BUTTON)) event.preventDefault();
    });
    document.addEventListener('focusout', event => {
        const target = event.target;
        if (!target || !target.classList) return;
        const input = target.classList.contains(BUTTON) ? inputOf(target) : (target.classList.contains(SECRET) ? target : null);
        if (input && !insideWrap(event.relatedTarget, wrapOf(input))) mask(input);
    });
    document.addEventListener('focusin', event => {
        const target = event.target;
        const wrap = target && target.classList && target.classList.contains(SECRET) ? wrapOf(target) : null;
        if (wrap) fit(wrap, target);
    });
    document.addEventListener('input', event => {
        const target = event.target;
        if (target && target.classList && target.classList.contains(REVEALED)) startTimer(target);
    });
    document.addEventListener('submit', event => maskAll(event.target), true);
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'hidden') maskAll();
    });
    // the login page translates without a reload
    document.addEventListener('omnia-login-language', () => {
        Array.from(document.getElementsByClassName(BUTTON)).forEach(button => {
            paint(button, button.getAttribute('aria-pressed') === 'true');
        });
    });

    // Something a view puts right after its field (password_policy.js inserts its meter "afterend")
    // goes after the wrapper, so the wrapper keeps only the field and its button.
    function keepWrapTidy(mutation) {
        const wrap = mutation.target;
        if (!wrap || !wrap.classList || !wrap.classList.contains(WRAP) || !wrap.parentNode) return;
        Array.from(mutation.addedNodes).reverse().forEach(node => {
            const own = node.classList && (node.classList.contains(SECRET) || node.classList.contains(BUTTON));
            if (!own && node.parentNode === wrap) wrap.parentNode.insertBefore(node, wrap.nextSibling);
        });
    }

    // Fields rendered later: one cheap lookup per batch of DOM changes (live collection, no full scan)
    const pending = document.getElementsByClassName(SECRET);
    new MutationObserver(mutations => {
        mutations.forEach(keepWrapTidy);
        // a new view replaces .content-view's children (router.js): nothing stays revealed across views
        if (mutations.some(m => m.target && m.target.classList && m.target.classList.contains('content-view'))) maskAll();
        for (const input of Array.from(pending)) {
            if (!input.dataset.secretReveal) attach(input);
        }
    }).observe(document.documentElement, { childList: true, subtree: true });

    // no window global of its own: it joins the namespace of the page that loaded it
    const home = window.Omnia || window.OmniaSetupRecovery;
    if (home) home.secretReveal = { scan, reveal, mask, toggle, maskAll };
    scan(document);
})(window, document);
