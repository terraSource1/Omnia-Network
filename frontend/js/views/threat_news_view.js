// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: view "Threat center" (route "centro-minacce", session 11).
// GET /api/threat-news (filters source, country, severity, since + limit/offset paging, session 9
// pager), GET /api/threat-news/sources (names, countries, last download, licence) and
// GET /api/threat-news/relevant (items that touch a device of the user's sites: the badges, and the
// list itself with "only my devices"). A CVE match means the device runs an affected version (the
// strong badge); a product-only match only means the product is installed ("product present").
// Content is in English as the sources publish it; the "Translate" button is in the detail.
// Every item field is attacker data: escaped, links only https (anything else is dropped).
// Panels: detail (threat_news_detail.js), attacks (threat_news_attacks.js), sources
// (threat_news_sources.js, Admin switches).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PAGE_SIZE = 50;
    const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    const SEVERITY_KEYS = {
        critical: 'threatnews.severity.critical',
        high: 'threatnews.severity.high',
        medium: 'threatnews.severity.medium',
        low: 'threatnews.severity.low'
    };
    const COLUMNS = ['threatnews.col.title', 'threatnews.col.source', 'threatnews.col.date', 'threatnews.col.severity'];
    const EMPTY_FILTER = { source: '', country: '', severity: '', since: '', exploited: '', mine: '' };
    // the badges are read from the first page of /relevant (the server's page cap)
    const RELEVANT_BADGE_LIMIT = 200;

    const state = {
        root: null, items: [], total: 0, offset: 0, error: false, loaded: false,
        sources: [], meta: null, relevant: new Map(), filter: { ...EMPTY_FILTER }, selected: null
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // only absolute https links are ever put in an href
    function safeLink(value) {
        if (typeof value !== 'string' || !value) return '';
        try {
            const url = new URL(value);
            return url.protocol === 'https:' ? url.href : '';
        } catch (e) {
            return '';
        }
    }

    // RFC 3339 text or seconds since the epoch
    function when(value) {
        if (value === null || value === undefined || value === '') return t('threatnews.never');
        const n = Number(value);
        const date = Number.isFinite(n) ? new Date(n * 1000) : new Date(String(value));
        if (Number.isNaN(date.getTime()) || date.getTime() <= 0) return t('threatnews.never');
        return date.toLocaleString(window.currentLang || undefined);
    }

    function sourceName(id) {
        const src = state.sources.find(s => String(s.id) === String(id));
        return src && src.name ? src.name : String(id || '—');
    }

    function countryName(code) {
        const c = String(code || '').toUpperCase();
        if (!c || c === 'INT') return t('threatnews.country.int');
        try {
            const names = new Intl.DisplayNames([window.currentLang || 'en'], { type: 'region' });
            return names.of(c) || c;
        } catch (e) {
            return c;
        }
    }

    function severityBadge(severity) {
        const key = SEVERITY_KEYS[severity];
        if (!key) return `<span class="tn-sev tn-sev-none">${esc(t('threatnews.severity.none'))}</span>`;
        return `<span class="tn-sev tn-sev-${esc(severity)}">${esc(t(key))}</span>`;
    }

    // {cve, product} for an item that touches a device of the user's sites, else null
    function matchOf(item) {
        if (item && item.match && typeof item.match === 'object') return item.match;
        return state.relevant.get(Number(item && item.id)) || null;
    }

    function flagBadges(item) {
        const exploited = item.exploited ? `<span class="tn-badge tn-badge-kev">${esc(t('threatnews.badge.exploited'))}</span>` : '';
        const match = matchOf(item);
        let mine = '';
        if (match && match.cve) mine = `<span class="tn-badge tn-badge-mine">${esc(t('threatnews.badge.relevant'))}</span>`;
        else if (match && match.product) mine = `<span class="tn-badge tn-badge-product" title="${esc(t('threatnews.badge.product_hint'))}">${esc(t('threatnews.badge.product'))}</span>`;
        return `${exploited} ${mine}`;
    }

    function options(values, selected, allKey) {
        const all = `<option value="">${esc(t(allKey))}</option>`;
        return all + values.map(v => `<option value="${esc(v.value)}" ${v.value === selected ? 'selected' : ''}>${esc(v.label)}</option>`).join('');
    }

    function renderFilters() {
        const f = state.filter;
        const sources = state.sources.map(s => ({ value: String(s.id), label: s.name || String(s.id) }));
        const countries = [...new Set(state.sources.map(s => String(s.country || '').toUpperCase()).filter(Boolean))]
            .map(c => ({ value: c, label: countryName(c) }));
        const severities = SEVERITIES.map(s => ({ value: s, label: t(SEVERITY_KEYS[s]) }));
        return `<form class="tn-filters" role="search" aria-label="${esc(t('threatnews.filter.title'))}" data-on-submit="Omnia.threatNews.view.applyFilters" data-prevent="1">
                <label>${esc(t('threatnews.filter.source'))}
                    <select id="tn-f-source">${options(sources, f.source, 'threatnews.filter.all')}</select></label>
                <label>${esc(t('threatnews.filter.country'))}
                    <select id="tn-f-country">${options(countries, f.country, 'threatnews.filter.all')}</select></label>
                <label>${esc(t('threatnews.filter.severity'))}
                    <select id="tn-f-severity">${options(severities, f.severity, 'threatnews.filter.all')}</select></label>
                <label>${esc(t('threatnews.filter.since'))}
                    <input type="date" id="tn-f-since" value="${esc(f.since)}"></label>
                <label class="tn-check"><input type="checkbox" id="tn-f-exploited" ${f.exploited ? 'checked' : ''}> ${esc(t('threatnews.filter.exploited'))}</label>
                <label class="tn-check"><input type="checkbox" id="tn-f-mine" ${f.mine ? 'checked' : ''}> ${esc(t('threatnews.filter.mine'))}</label>
                <button type="submit" class="btn btn-primary">${esc(t('threatnews.filter.apply'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.threatNews.view.resetFilters">${esc(t('threatnews.filter.reset'))}</button>
            </form>`;
    }

    // the server says when an enabled source last downloaded; offline the stored items stay
    function freshness() {
        const meta = state.meta || {};
        if (meta.env_enabled === false) return `<p class="tn-banner tn-banner-warn" role="status">${esc(t('threatnews.env_off'))}</p>`;
        const enabled = state.sources.filter(s => s.enabled);
        if (!enabled.length) return `<p class="tn-banner tn-banner-warn" role="status">${esc(t('threatnews.no_sources'))}</p>`;
        const text = `<p class="tn-muted">${esc(t('threatnews.last_updated', { when: when(meta.last_updated) }))}</p>`;
        return enabled.some(s => s.last_error) ? `${text}<p class="tn-banner tn-banner-warn" role="status">${esc(t('threatnews.stale'))}</p>` : text;
    }

    function itemRow(item) {
        const selected = state.selected && Number(state.selected.id) === Number(item.id) ? 'tn-row-selected' : '';
        const args = esc(JSON.stringify([Number(item.id)]));
        return `<tr class="${selected}">
            <td><button type="button" class="tn-link" data-on-click="Omnia.threatNews.view.open" data-args="${args}">${esc(item.title || '—')}</button>
                <div>${flagBadges(item)}</div></td>
            <td>${esc(sourceName(item.source))}<div class="tn-muted">${esc(countryName(item.country))}</div></td>
            <td class="tn-muted">${esc(when(item.published))}</td>
            <td>${severityBadge(item.severity)}</td>
        </tr>`;
    }

    function renderList() {
        if (state.error) return `<p class="tn-banner tn-banner-warn" role="alert">${esc(t('threatnews.load_error'))}</p>`;
        if (!state.loaded) return `<p class="tn-muted">${esc(t('loading'))}</p>`;
        if (!state.items.length) return `<p class="tn-muted">${esc(t('threatnews.no_items'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="tn-table-wrap"><table class="tn-table"><thead><tr>${head}</tr></thead>
                <tbody>${state.items.map(itemRow).join('')}</tbody></table></div>
            ${Omnia.pager.render({ total: state.total, limit: PAGE_SIZE, offset: state.offset, action: 'Omnia.threatNews.view.page' })}`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <div class="tn-view">
                <div class="tn-header">
                    <h2>🌍 ${esc(t('threatnews.title'))}</h2>
                    <p class="tn-muted">${esc(t('threatnews.subtitle'))}</p>
                </div>
                <div id="tn-alert-notice-slot"></div>
                <div id="tn-vuln-setup-slot"></div>
                ${freshness()}
                <div id="tn-sources-slot"></div>
                <div id="tn-attacks-slot"></div>
                <div id="tn-quarantine-slot"></div>
                <h3>${esc(t('threatnews.list_title'))}</h3>
                ${renderFilters()}
                <div id="tn-list-slot" aria-live="polite">${renderList()}</div>
                <div id="tn-detail-slot"></div>
            </div>`;
        // no alert channel: Omnia finds vulnerabilities but cannot tell anyone (Admins)
        if (Omnia.alerts && Omnia.alerts.mountVulnNotice) Omnia.alerts.mountVulnNotice(state.root.querySelector('#tn-alert-notice-slot'));
        // vulnerability downloads off / e-mail warnings off (session 20f)
        if (Omnia.vulnSetup) Omnia.vulnSetup.mountFetched(state.root.querySelector('#tn-vuln-setup-slot'));
        const sources = state.root.querySelector('#tn-sources-slot');
        if (sources && Omnia.threatNews.sources) Omnia.threatNews.sources.mount(sources, state.sources, reloadAll);
        const attacks = state.root.querySelector('#tn-attacks-slot');
        if (attacks && Omnia.threatNews.attacks) Omnia.threatNews.attacks.mount(attacks);
        const quarantine = state.root.querySelector('#tn-quarantine-slot');
        if (quarantine && Omnia.threatNews.quarantine) Omnia.threatNews.quarantine.mount(quarantine);
        mountDetail();
    }

    // the list and the detail change without reloading the other panels
    function renderListOnly() {
        const slot = state.root && state.root.querySelector('#tn-list-slot');
        if (!slot) return render();
        slot.innerHTML = renderList();
        mountDetail();
    }

    function mountDetail() {
        const slot = state.root && state.root.querySelector('#tn-detail-slot');
        if (slot && Omnia.threatNews.detail) Omnia.threatNews.detail.mount(slot, state.selected);
    }

    function query() {
        const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(state.offset) });
        Object.keys(EMPTY_FILTER).filter(k => k !== 'mine').forEach(k => { if (state.filter[k]) params.set(k, state.filter[k]); });
        return params.toString();
    }

    function matchesOf(data) {
        const list = data && Array.isArray(data.items) ? data.items : [];
        return new Map(list.filter(x => x && x.match).map(x => [Number(x.id), x.match]));
    }

    // "only my devices" lists /relevant (newest first, paged; the other filters do not apply there)
    async function loadList() {
        try {
            const path = state.filter.mine
                ? `/api/threat-news/relevant?limit=${PAGE_SIZE}&offset=${state.offset}`
                : `/api/threat-news?${query()}`;
            const data = await Omnia.api.get(path);
            state.items = Array.isArray(data) ? data : (data && Array.isArray(data.items) ? data.items : []);
            state.total = data && Number.isFinite(Number(data.total)) ? Number(data.total) : state.items.length;
            state.error = false;
        } catch (e) {
            console.debug('Threat news not loaded', e);
            state.items = [];
            state.total = 0;
            state.error = true;
        }
        state.loaded = true;
    }

    async function reloadAll() {
        const [sources, relevant] = await Promise.all([
            Omnia.api.get('/api/threat-news/sources').catch(() => null),
            Omnia.api.get(`/api/threat-news/relevant?limit=${RELEVANT_BADGE_LIMIT}`).catch(() => null),
            loadList()
        ]);
        state.meta = sources && !Array.isArray(sources) ? sources : null;
        state.sources = Array.isArray(sources) ? sources : (sources && Array.isArray(sources.sources) ? sources.sources : []);
        state.relevant = matchesOf(relevant);
        render();
    }

    async function page(offset) {
        state.offset = Math.max(0, Number(offset) || 0);
        state.selected = null;
        await loadList();
        renderListOnly();
    }

    function readFilters() {
        const value = id => {
            const el = state.root && state.root.querySelector(id);
            return el ? String(el.value || '') : '';
        };
        const since = value('#tn-f-since');
        const exploited = state.root && state.root.querySelector('#tn-f-exploited');
        const mine = state.root && state.root.querySelector('#tn-f-mine');
        return {
            source: value('#tn-f-source'),
            country: value('#tn-f-country'),
            severity: SEVERITIES.includes(value('#tn-f-severity')) ? value('#tn-f-severity') : '',
            since: /^\d{4}-\d{2}-\d{2}$/.test(since) ? since : '',
            exploited: exploited && exploited.checked ? 'true' : '',
            mine: mine && mine.checked ? 'true' : ''
        };
    }

    async function applyFilters() {
        state.filter = readFilters();
        await page(0);
    }

    async function resetFilters() {
        state.filter = { ...EMPTY_FILTER };
        state.offset = 0;
        state.selected = null;
        await loadList();
        render();
    }

    function open(id) {
        state.selected = state.items.find(i => Number(i.id) === Number(id)) || null;
        renderListOnly();
        const slot = state.root && state.root.querySelector('#tn-detail-slot');
        if (slot && typeof slot.scrollIntoView === 'function') slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function closeDetail() {
        state.selected = null;
        renderListOnly();
    }

    async function renderThreatNewsView(container) {
        state.root = container;
        state.items = [];
        state.total = 0;
        state.offset = 0;
        state.loaded = false;
        state.error = false;
        state.selected = null;
        state.filter = { ...EMPTY_FILTER };
        render();
        await reloadAll();
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.view = {
        safeLink, when, sourceName, countryName, severityBadge, flagBadges,
        open, closeDetail, page, applyFilters, resetFilters
    };
    window.renderThreatNewsView = renderThreatNewsView;
})(window);
