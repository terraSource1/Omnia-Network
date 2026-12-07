// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings › Sistema › HTTPS (session 4n B).
// The state of the built-in HTTPS (on in Omnia, through a reverse proxy such as Caddy, or off), the
// SHA-256 fingerprint and expiry of Omnia's local certificate authority, the button that downloads
// it (GET /api/system/https/ca.crt, Admin only) and a short guide to install it on Windows, macOS,
// iPhone/iPad, Android and Linux. Every value from the server is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function (window) {
    'use strict';

    const API = '/api/system/https';
    // per state: [badge class, badge text, explanation] (literal keys, so the key check finds them)
    const STATES = {
        native: ['u-badge--success', () => t('https_card.state_native'), () => t('https_card.explain_native')],
        proxy: ['u-badge--info', () => t('https_card.state_proxy'), () => t('https_card.explain_proxy')],
        off: ['u-badge--warning', () => t('https_card.state_off'), () => t('https_card.explain_off')],
        error: ['u-badge--danger', () => t('https_card.state_error'), () => t('https_card.explain_error')]
    };
    // [system name, steps] of the installation guide
    const GUIDE = [
        () => [t('https_card.os.windows'), t('https_card.guide.windows')],
        () => [t('https_card.os.macos'), t('https_card.guide.macos')],
        () => [t('https_card.os.ios'), t('https_card.guide.ios')],
        () => [t('https_card.os.android'), t('https_card.guide.android')],
        () => [t('https_card.os.linux'), t('https_card.guide.linux')]
    ];

    function date(seconds) {
        if (!seconds) return '—';
        const lang = window.currentLang || 'it';
        try {
            return new Date(seconds * 1000).toLocaleDateString(lang, { year: 'numeric', month: 'long', day: 'numeric' });
        } catch (e) {
            return new Date(seconds * 1000).toISOString().slice(0, 10);
        }
    }

    // the https:// address of this page's host on Omnia's port (the host as the browser typed it)
    function httpsAddress(port) {
        const host = window.location.hostname.includes(':') ? `[${window.location.hostname}]` : window.location.hostname;
        return `https://${host}${Number(port) === 443 ? '' : ':' + Number(port)}/`;
    }

    // [label, text, css class of the value] rows of the facts list
    function facts(data) {
        const rows = [];
        const cert = data.certificate;
        if (cert) {
            const source = cert.source === 'user' ? t('https_card.source_user') : t('https_card.source_omnia');
            rows.push([t('https_card.certificate'), `${source} · ${t('https_card.expires', { date: date(cert.not_after) })}`, '']);
            const names = Array.isArray(cert.names) ? cert.names : [];
            rows.push([t('https_card.names'), names.join(', ') || '—', 'u-break']);
        }
        if (data.ca) {
            rows.push([t('https_card.ca_fingerprint'), String(data.ca.sha256 || '—'), 'u-mono u-break']);
            rows.push([t('https_card.ca_expiry'), date(data.ca.not_after), '']);
        }
        return rows;
    }

    function body(data) {
        const state = STATES[data.state] ? data.state : 'off';
        const [badge, label, explain] = STATES[state];
        const url = state === 'native' && !data.request_https && data.port ? httpsAddress(data.port) : '';
        return `<p class="cfg-muted">${escapeHTML(explain())}</p>
            <dl class="cfg-profile">
                <div><dt>${escapeHTML(t('https_card.state'))}</dt><dd><span class="u-badge ${escapeHTML(badge)}">${escapeHTML(label())}</span></dd></div>
                ${facts(data).map(([name, text, cls]) => `<div><dt>${escapeHTML(name)}</dt><dd class="${escapeHTML(cls)}">${escapeHTML(text)}</dd></div>`).join('')}
            </dl>
            ${state === 'error' && data.error ? `<div class="u-alert u-alert--danger u-mt-8">${escapeHTML(data.error)}</div>` : ''}
            ${url ? `<p class="u-mt-8"><a class="btn btn-sm" href="${escapeHTML(url)}" rel="noopener">${escapeHTML(t('https_card.open_https', { url }))}</a></p>` : ''}
            ${data.ca ? `<p class="u-mt-8"><a class="btn btn-primary" href="${escapeHTML(API)}/ca.crt" download="omnia-ca.crt">⬇ ${escapeHTML(t('https_card.download'))}</a></p>` : ''}
            ${data.ca ? `<div class="u-mt-16"><strong>${escapeHTML(t('https_card.guide_title'))}</strong>
                <p class="cfg-muted">${escapeHTML(t('https_card.guide_verify'))}</p>
                ${GUIDE.map(texts => texts()).map(([name, steps]) => `<details class="u-mt-8">
                    <summary class="u-pointer"><strong>${escapeHTML(name)}</strong></summary>
                    <p class="cfg-muted u-mt-8">${escapeHTML(steps)}</p>
                </details>`).join('')}</div>` : ''}`;
    }

    async function load() {
        const slot = document.getElementById('cfg-https-body');
        if (!slot) return;
        try {
            const data = await Omnia.api.get(API);
            slot.innerHTML = body(data || {});
        } catch (e) {
            slot.innerHTML = `<p class="cfg-error">${escapeHTML(t('https_card.load_error'))}</p>`;
        }
    }

    function render() {
        return `
            <div class="settings-card" id="cfg-https-card">
                <div class="settings-card-header"><div><h3>🔒 ${escapeHTML(t('config.sec.https.name'))}</h3></div></div>
                <div id="cfg-https-body"><p class="cfg-muted">${escapeHTML(t('https_card.loading'))}</p></div>
            </div>`;
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.https = { render, load, body };
})(window);
