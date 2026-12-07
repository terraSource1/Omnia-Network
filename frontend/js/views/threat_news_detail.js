// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: detail of one news item (session 11).
// Shows the item as stored (title, source, date, severity, summary when the source's licence allows
// it, the CVEs and products it names), the "Translate" button (threat_news_translate.js) and the
// devices of the inventory it touches: GET /api/threat-news/:id/devices (scope-filtered by the
// server, so a user only sees the devices of their sites).
// Every field comes from an external feed or a scanned device: escaped, links only https.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const state = { slot: null, item: null, devices: null, devicesError: false, maxDevices: 500 };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function list(values) {
        const items = Array.isArray(values) ? values : [];
        if (!items.length) return `<span class="tn-muted">—</span>`;
        return items.map(v => `<code class="tn-tag">${esc(v)}</code>`).join(' ');
    }

    // via "cve": the device runs an affected version (the vulnerability matcher checked it);
    // via "product": the product is installed, its version may not be affected
    function deviceMatch(d) {
        if (d.via === 'cve') {
            const fixed = d.fixed ? ` · ${esc(t('threatnews.detail.fixed', { version: d.fixed }))}` : '';
            return `<span class="tn-badge tn-badge-mine">${esc(t('threatnews.detail.via_cve', { cve: d.matched || d.finding || '' }))}</span>`
                + `${d.kev ? ` <span class="tn-badge tn-badge-kev">${esc(t('threatnews.badge.exploited'))}</span>` : ''}`
                + ` <span class="tn-muted">${esc([d.product, d.version].filter(Boolean).join(' '))}${fixed}</span>`;
        }
        return `<span class="tn-badge tn-badge-product">${esc(t('threatnews.badge.product'))}</span>`
            + ` <span class="tn-muted">${esc(t('threatnews.detail.via_product', { product: d.matched || d.product || '', version: d.version || '?' }))}</span>`;
    }

    function deviceRows(devices) {
        return devices.map(d => `<tr><td>${esc(d.name || d.ip || '—')}</td>`
            + `<td class="tn-muted">${esc(d.ip || '')}</td>`
            + `<td>${deviceMatch(d)}</td></tr>`).join('');
    }

    function renderDevices() {
        if (state.devicesError) return `<p class="tn-banner tn-banner-warn" role="alert">${esc(t('threatnews.detail.devices_error'))}</p>`;
        if (!state.devices) return `<p class="tn-muted">${esc(t('loading'))}</p>`;
        if (!state.devices.length) return `<p class="tn-muted">${esc(t('threatnews.detail.no_devices'))}</p>`;
        const capped = state.devices.length >= state.maxDevices
            ? `<p class="tn-muted">${esc(t('threatnews.detail.devices_capped', { n: state.maxDevices }))}</p>` : '';
        const head = ['threatnews.detail.device', 'threatnews.detail.address', 'threatnews.detail.match']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<p class="tn-muted">${esc(t('threatnews.detail.product_note'))}</p>
            <div class="tn-table-wrap"><table class="tn-table"><thead><tr>${head}</tr></thead>
            <tbody>${deviceRows(state.devices)}</tbody></table></div>${capped}`;
    }

    function translateButton() {
        if (!Omnia.threatNews.translator || !Omnia.threatNews.translator.targetFor(state.item)) return '';
        return `<button type="button" class="btn" data-on-click="Omnia.threatNews.detail.translate" data-args='["$el"]'>${esc(t('threatnews.translate.button'))}</button>`;
    }

    function render() {
        if (!state.slot) return;
        const item = state.item;
        if (!item) {
            state.slot.innerHTML = '';
            return;
        }
        const views = Omnia.threatNews.view;
        const link = views.safeLink(item.link);
        const summary = item.summary
            ? `<p class="tn-summary">${esc(item.summary)}</p>`
            : `<p class="tn-muted">${esc(t('threatnews.detail.no_summary'))}</p>`;
        state.slot.innerHTML = `
            <section class="tn-detail glass-panel" aria-labelledby="tn-detail-title">
                <div class="tn-detail-head">
                    <h3 id="tn-detail-title">${esc(item.title)}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.threatNews.detail.close">${esc(t('threatnews.detail.close'))}</button>
                </div>
                <p class="tn-muted">${esc(views.sourceName(item.source))} · ${esc(views.countryName(item.country))} · ${esc(views.when(item.published))}</p>
                <p>${views.severityBadge(item.severity)} ${views.flagBadges(item)}</p>
                ${summary}
                ${item.attribution ? `<p class="tn-muted">${esc(item.attribution)}</p>` : ''}
                <div class="tn-detail-actions">
                    ${link ? `<a class="btn" href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(t('threatnews.link'))} ↗</a>` : ''}
                    ${translateButton()}
                </div>
                <div class="tn-translation" id="tn-translation" hidden aria-live="polite"></div>
                <h4>${esc(t('threatnews.detail.cves'))}</h4>
                <p>${list(item.cves)}</p>
                <h4>${esc(t('threatnews.detail.products'))}</h4>
                <p>${list(item.products)}</p>
                <h4>${esc(t('threatnews.detail.devices'))}</h4>
                ${renderDevices()}
            </section>`;
    }

    async function loadDevices(id) {
        try {
            const data = await Omnia.api.get(`/api/threat-news/${encodeURIComponent(id)}/devices`);
            if (!state.item || state.item.id !== id) return;
            state.devices = Array.isArray(data) ? data : (data && Array.isArray(data.devices) ? data.devices : []);
            if (data && Number(data.max) > 0) state.maxDevices = Number(data.max);
        } catch (e) {
            console.debug('Matched devices not loaded', e);
            if (!state.item || state.item.id !== id) return;
            state.devicesError = true;
        }
        render();
    }

    function mount(slot, item) {
        state.slot = slot;
        state.item = item || null;
        state.devices = null;
        state.devicesError = false;
        render();
        if (state.item) loadDevices(state.item.id);
    }

    function close() {
        if (Omnia.threatNews.view) Omnia.threatNews.view.closeDetail();
    }

    function translate(button) {
        const output = state.slot && state.slot.querySelector('#tn-translation');
        return Omnia.threatNews.translator.translate(state.item, output, button);
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.detail = { mount, close, translate };
})(window);
