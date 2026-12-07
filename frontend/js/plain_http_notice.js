// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - "Unencrypted connection" notice (session 20x).
// Session 4n B: Omnia has its own HTTPS on the same port, on by default when it listens on the
// network (plain HTTP pages from other machines are then redirected). `loadHint()` asks the public
// /api/system/https/hint once; with HTTPS on, the link points to https://<host>:<Omnia's port>/ and
// the texts say so. Otherwise HTTPS is a reverse proxy (Caddy on 443) that whoever installed the
// server switches on once (backend/deploy/https/README.md), and the person is told instead:
// - in the app and on the login page, when the page was opened over http:// from another machine
//   (not localhost): what it means, how HTTPS is switched on and a link to the https:// address;
// - on the last screen of the first setup (setup_rescue_key.js), also on this machine: plain HTTP is
//   safe here, other PCs must not use it before HTTPS is on.
// Every text is set with textContent; the link is built from location.hostname only.
// No window global of its own: it joins Omnia (app, after api_client.js) or OmniaSetupRecovery
// (login page, loaded by setup_and_recovery.js) as `plainHttp`.
// API: plainHttp = { isLocalHost(host), remotePlainHttp(loc), httpsUrl(loc, hint), loadHint(), build(doc, t, loc, opts), mountApp(t) }

(function (window) {
    'use strict';

    const GUIDE = 'backend/deploy/https/README.md';
    const HIDDEN_KEY = 'omnia_http_notice_hidden';
    const LOOPBACK_V4 = /^127(\.\d{1,3}){3}$/;
    const HINT_URL = '/api/system/https/hint';
    // {native, port} once loadHint() answered; null: not asked (or no answer), the proxy texts
    let hint = null;

    // localhost, 127.x.x.x, ::1 and *.localhost never leave this machine
    function isLocalHost(hostname) {
        const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
        return host === 'localhost' || host.endsWith('.localhost') || host === '::1' || LOOPBACK_V4.test(host);
    }

    function plainHttp(loc) {
        return Boolean(loc) && loc.protocol === 'http:';
    }

    function remotePlainHttp(loc) {
        return plainHttp(loc) && !isLocalHost(loc.hostname);
    }

    function nativeHint(h) {
        return Boolean(h && h.native === true && Number.isInteger(h.port) && h.port > 0 && h.port < 65536);
    }

    // with Omnia's own HTTPS: the same name on Omnia's port; else the default HTTPS port (where the
    // proxy of the guide listens)
    function httpsUrl(loc, h) {
        const name = String(loc.hostname || '').includes(':') ? `[${loc.hostname}]` : loc.hostname;
        const given = h === undefined ? hint : h;
        if (nativeHint(given)) return `https://${name}${given.port === 443 ? '' : ':' + given.port}/`;
        return `https://${name}/`;
    }

    // asks once whether Omnia's own HTTPS is on; never fails (no answer: the proxy texts)
    function loadHint() {
        if (hint) return Promise.resolve(hint);
        return window.fetch(HINT_URL, { cache: 'no-store' })
            .then(r => (r.ok ? r.json() : null))
            .then(body => { hint = nativeHint(body) ? { native: true, port: body.port } : { native: false }; return hint; })
            .catch(() => null);
    }

    function el(doc, tag, className, text) {
        const node = doc.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    // The notice as an element. opts.onHide adds a "Hide" button that calls it.
    function build(doc, t, loc, opts) {
        const options = opts || {};
        const remote = remotePlainHttp(loc);
        const native = nativeHint(options.hint === undefined ? hint : options.hint);
        const url = httpsUrl(loc, options.hint);
        const box = el(doc, 'div', 'omnia-http-notice');
        box.setAttribute('role', 'note');
        box.appendChild(el(doc, 'strong', 'omnia-http-notice-title', `🔓 ${t('https_notice.title')}`));
        if (remote) {
            box.appendChild(el(doc, 'p', '', t('https_notice.body')));
            box.appendChild(el(doc, 'p', '', native ? t('https_notice.how_native') : t('https_notice.how', { guide: GUIDE })));
            const link = el(doc, 'a', 'omnia-http-notice-link', t('https_notice.open', { url }));
            link.href = url;
            link.rel = 'noopener';
            box.appendChild(link);
            box.appendChild(el(doc, 'small', 'omnia-http-notice-hint', native ? t('https_notice.open_hint_native') : t('https_notice.open_hint')));
        } else if (native) {
            box.appendChild(el(doc, 'p', '', t('https_notice.local_native', { url: httpsUrl({ hostname: '<server>' }, options.hint) })));
        } else {
            box.appendChild(el(doc, 'p', '', t('https_notice.local', { guide: GUIDE })));
        }
        if (typeof options.onHide === 'function') {
            const hide = el(doc, 'button', 'omnia-http-notice-hide', t('https_notice.hide'));
            hide.type = 'button';
            hide.addEventListener('click', options.onHide);
            box.appendChild(hide);
        }
        return box;
    }

    function hiddenThisSession() {
        try {
            return window.sessionStorage.getItem(HIDDEN_KEY) === '1';
        } catch (e) {
            return false;
        }
    }

    // In the app: a card in the lower left corner, until hidden for this browser session.
    function mountApp(t) {
        const doc = window.document;
        if (!remotePlainHttp(window.location) || hiddenThisSession() || doc.getElementById('omnia-http-notice')) return null;
        const box = build(doc, t, window.location, {
            onHide: () => {
                try {
                    window.sessionStorage.setItem(HIDDEN_KEY, '1');
                } catch (e) { /* private mode: hidden until the page reloads */ }
                box.remove();
            }
        });
        box.id = 'omnia-http-notice';
        box.classList.add('omnia-http-notice-floating');
        doc.body.appendChild(box);
        return box;
    }

    const api = { isLocalHost, remotePlainHttp, httpsUrl, loadHint, build, mountApp, GUIDE };
    // the login page first (it may also have a small Omnia object of its own)
    const host = window.OmniaSetupRecovery || window.Omnia;
    if (host) host.plainHttp = api;
})(window);
