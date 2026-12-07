// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: "Attacks in progress" panel (session 11).
// GET /api/threat-news/attacks answers both windows at once ({last_24h, last_7d, truncated}), built
// only from Omnia's own detections (port-scan/canary detector, brute force, threat-feed hits in
// flows and CTI matches, malware findings), never from the news feeds, and filtered by the
// user's sites. Shows the most attacked ports and the known malicious servers seen. Addresses,
// feed names and labels come from the network and from feeds: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const WINDOWS = [
        { id: 'last_24h', key: 'threatnews.attacks.window_24h' },
        { id: 'last_7d', key: 'threatnews.attacks.window_7d' }
    ];

    const state = { slot: null, window: 'last_24h', data: null, error: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // `YYYY-MM-DD HH:MM:SS` in UTC, as SQLite stores it
    function seen(value) {
        const text = String(value || '');
        return Omnia.threatNews.view.when(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(text) ? `${text.replace(' ', 'T')}Z` : text);
    }

    function windowButtons() {
        return WINDOWS.map(w => `<button type="button" class="btn" `
            + `aria-pressed="${w.id === state.window ? 'true' : 'false'}" data-on-click="Omnia.threatNews.attacks.setWindow" `
            + `data-args="${esc(JSON.stringify([w.id]))}">${esc(t(w.key))}</button>`).join(' ');
    }

    function portsTable(ports) {
        if (!ports.length) return `<p class="tn-muted">${esc(t('threatnews.attacks.none'))}</p>`;
        return `<table class="tn-table"><thead><tr>
                <th scope="col">${esc(t('threatnews.attacks.port'))}</th>
                <th scope="col">${esc(t('threatnews.attacks.sources'))}</th>
            </tr></thead><tbody>${ports.map(p => `<tr><td>${esc(Number(p.port) || 0)}</td>`
                + `<td>${esc(Number(p.sources) || 0)}</td></tr>`).join('')}</tbody></table>`;
    }

    function serversTable(servers) {
        if (!servers.length) return `<p class="tn-muted">${esc(t('threatnews.attacks.none'))}</p>`;
        return `<table class="tn-table"><thead><tr>
                <th scope="col">${esc(t('threatnews.attacks.server'))}</th>
                <th scope="col">${esc(t('threatnews.attacks.threat'))}</th>
                <th scope="col">${esc(t('threatnews.attacks.devices'))}</th>
                <th scope="col">${esc(t('threatnews.attacks.last_seen'))}</th>
            </tr></thead><tbody>${servers.map(s => `<tr><td>${esc(s.ip || '—')}</td>`
                + `<td>${esc(s.threat || '—')}${s.feed ? ` <span class="tn-muted">${esc(s.feed)}</span>` : ''}</td>`
                + `<td>${esc(Number(s.devices) || 0)}</td>`
                + `<td class="tn-muted">${esc(seen(s.last_seen))}</td></tr>`).join('')}</tbody></table>`;
    }

    function body() {
        if (state.error) return `<p class="tn-banner tn-banner-warn" role="alert">${esc(t('threatnews.attacks.error'))}</p>`;
        if (!state.data) return `<p class="tn-muted">${esc(t('loading'))}</p>`;
        const w = state.data[state.window] || {};
        const ports = Array.isArray(w.top_ports) ? w.top_ports : [];
        const servers = Array.isArray(w.malware_servers) ? w.malware_servers : [];
        const truncated = state.data.truncated
            ? `<p class="tn-banner tn-banner-warn" role="status">${esc(t('threatnews.attacks.truncated', { n: Number(state.data.max_rows) || 0 }))}</p>` : '';
        return `${truncated}<p>${esc(t('threatnews.attacks.totals', { detections: Number(w.detections) || 0, malware: Number(w.malware_hits) || 0 }))}</p>
            <div class="tn-attacks-grid">
                <div><h4>${esc(t('threatnews.attacks.ports'))}</h4>${portsTable(ports)}</div>
                <div><h4>${esc(t('threatnews.attacks.servers'))}</h4>${serversTable(servers)}</div>
            </div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="tn-attacks glass-panel" aria-labelledby="tn-attacks-title">
                <div class="tn-detail-head">
                    <h3 id="tn-attacks-title">${esc(t('threatnews.attacks.title'))}</h3>
                    <div role="group" aria-label="${esc(t('threatnews.attacks.window'))}">${windowButtons()}</div>
                </div>
                <p class="tn-muted">${esc(t('threatnews.attacks.own_only'))}</p>
                ${body()}
            </section>`;
    }

    async function load() {
        try {
            state.data = (await Omnia.api.get('/api/threat-news/attacks')) || {};
            state.error = false;
        } catch (e) {
            console.debug('Attacks panel not loaded', e);
            state.error = true;
        }
        render();
    }

    // both windows came in one answer: switching only redraws
    function setWindow(id) {
        if (!WINDOWS.some(w => w.id === id) || id === state.window) return;
        state.window = id;
        render();
    }

    function mount(slot) {
        state.slot = slot;
        state.data = null;
        state.error = false;
        render();
        load();
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.attacks = { mount, setWindow };
})(window);
