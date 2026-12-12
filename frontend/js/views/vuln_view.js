// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: view "Vulnerabilities" (route "vulnerabilita").
// GET /api/vuln/status (switches, sources with licence, totals) and GET /api/vuln/assets (one row
// per PC, SNMP device and recognised smart device (`iot`, session 15): findings, already exploited
// (KEV), critical, items not identified; a Linux server read over SSH (`ssh`, session 19f) also
// shows the security updates its own package manager reports, which are not CVEs).
// The lists are downloaded and matched on the Omnia server: nothing is looked up online.
// A row opens its detail (views/vuln_detail.js, Omnia.vuln.detail); the Admin card is in
// views/vuln_settings.js (Omnia.vuln.settings); downloads off and e-mail warnings off are told by
// components/vuln_setup_notice.js (Omnia.vulnSetup). Asset names come from PCs and devices: escaped.
// Administrator and IT Manager only (the server refuses /api/vuln/assets below Admin): others see a
// line saying so and nothing is asked.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['vuln.col.asset', 'vuln.col.kind', 'vuln.col.kev', 'vuln.col.critical', 'vuln.col.findings', 'vuln.col.not_identified', 'vuln.col.security_updates', 'vuln.col.checked'];
    const KIND_KEYS = { agent: 'vuln.kind.agent', snmp: 'vuln.kind.snmp', iot: 'vuln.kind.iot', biomed: 'vuln.kind.biomed', ot: 'vuln.kind.ot', ssh: 'vuln.kind.ssh' };

    const state = { root: null, status: null, assets: null, error: false, selected: null };

    Omnia.vuln = Omnia.vuln || {};

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return t('vuln.never');
        return new Date(n * 1000).toLocaleString(window.currentLang || undefined);
    }
    Omnia.vuln.when = when;

    function banner() {
        const s = state.status;
        if (!s) return '';
        let key = null;
        let cls = 'vuln-banner-warn';
        if (!s.env_enabled) key = 'vuln.banner.env_off';
        else if (s.running) { key = 'vuln.banner.running'; cls = 'vuln-banner-info'; }
        // no CVE list: the setup notice and the totals line already say so (with a button for Admins)
        else if (state.assets && !state.assets.lists_downloaded && s.cve_lists_downloaded !== false) key = 'vuln.banner.no_lists';
        return key ? `<p class="vuln-banner ${cls}" role="status">${esc(t(key))}</p>` : '';
    }

    function totals() {
        const s = state.status;
        if (!s || !s.totals) return '';
        // KEV alone (the Threat centre downloads it) checks nothing: never "0 vulnerabilities" then
        if (s.cve_lists_downloaded === false) {
            return `<p class="vuln-banner vuln-banner-warn" role="status">${esc(t('vuln.totals_no_cve', { kev: Number(s.totals.kev) || 0 }))}</p>`;
        }
        return `<p class="vuln-muted">${esc(t('vuln.totals', {
            vulnerabilities: Number(s.totals.vulnerabilities) || 0,
            kev: Number(s.totals.kev) || 0
        }))}${s.lite ? ' ' + esc(t('vuln.lite')) : ''}</p>`;
    }

    function sourceRow(src) {
        let stateText = t('vuln.source.never');
        let cls = 'vuln-src-missing';
        if (src.error) { stateText = t('vuln.source.error'); cls = 'vuln-src-error'; }
        else if (src.updated_at) { stateText = when(src.updated_at); cls = 'vuln-src-ok'; }
        const truncated = src.truncated ? ` <span class="vuln-flag">${esc(t('vuln.source.truncated'))}</span>` : '';
        return `<tr>
            <td>${esc(src.name)}</td>
            <td class="${cls}">${esc(stateText)}${truncated}</td>
            <td>${esc(Number(src.entries) || 0)}</td>
            <td class="vuln-muted">${esc(src.licence)}</td>
        </tr>`;
    }

    function renderSources() {
        const s = state.status;
        if (!s || !Array.isArray(s.sources)) return '';
        const head = ['vuln.source.name', 'vuln.source.updated', 'vuln.source.entries', 'vuln.source.licence'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<details class="vuln-sources">
            <summary>${esc(t('vuln.sources_title'))}</summary>
            <p class="vuln-muted">${esc(t('vuln.local_only'))}</p>
            <div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead>
            <tbody>${s.sources.map(sourceRow).join('')}</tbody></table></div>
            <p class="vuln-muted">${esc(s.nvd_notice || '')}</p>
        </details>`;
    }

    function count(n, cls) {
        const v = Number(n) || 0;
        return v > 0 ? `<span class="${cls}">${esc(v)}</span>` : '0';
    }

    function assetRow(a) {
        const args = esc(JSON.stringify([a.kind, Number(a.id)]));
        const selected = state.selected && state.selected.kind === a.kind && state.selected.id === Number(a.id) ? 'vuln-row-selected' : '';
        const unknown = Number(a.not_identified) || 0;
        // no CVE list yet: the asset was not checked, its 0 would read as "safe"
        // no program of the asset recognised (a Linux distribution's packages): its 0 means "not checked" as well
        const noneIdentified = (Number(a.items) || 0) > 0 && unknown >= (Number(a.items) || 0);
        const listsMissing = !!(state.assets && state.assets.lists_downloaded === false);
        const reason = listsMissing ? t('vuln.not_checked') : t('vuln.none_identified');
        const notChecked = `<span class="vuln-unknown" title="${esc(reason)}" aria-label="${esc(reason)}">—</span>`;
        const checked = !listsMissing && !noneIdentified;
        return `<tr class="${selected}">
            <td><button type="button" class="vuln-link" data-on-click="Omnia.vuln.open" data-args="${args}">${esc(a.name || '—')}</button></td>
            <td>${esc(t(KIND_KEYS[a.kind] || 'vuln.kind.agent'))}</td>
            <td>${checked ? count(a.kev, 'vuln-kev') : notChecked}</td>
            <td>${checked ? count(a.critical, 'vuln-sev vuln-sev-critical') : notChecked}</td>
            <td>${checked ? `${esc(Number(a.findings) || 0)}${a.truncated ? ' +' : ''}` : notChecked}</td>
            <td>${unknown > 0 ? `<span class="vuln-unknown">${esc(t('vuln.not_identified_count', { n: unknown, total: Number(a.items) || 0 }))}</span>` : '0'}</td>
            <td>${count(a.security_updates, 'vuln-updates')}</td>
            <td class="vuln-muted">${esc(when(a.checked_at))}</td>
        </tr>`;
    }

    function renderAssets() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('vuln.load_error'))}</p>`;
        if (!state.assets) return `<p>${esc(t('loading'))}</p>`;
        const assets = Array.isArray(state.assets.assets) ? state.assets.assets : [];
        if (!assets.length) return `<p class="vuln-muted">${esc(t('vuln.no_assets'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead>
            <tbody>${assets.map(assetRow).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <div class="vuln-view">
                <div class="vuln-header">
                    <h2>🛡️ ${esc(t('vuln.title'))}</h2>
                    <p class="vuln-muted">${esc(t('vuln.subtitle'))}</p>
                </div>
                <div id="vuln-alert-notice-slot"></div>
                <div id="vuln-setup-slot"></div>
                ${banner()}
                <div id="vuln-settings-slot"></div>
                ${totals()}
                ${renderSources()}
                <h3>${esc(t('vuln.assets_title'))}</h3>
                ${renderAssets()}
                <div id="vuln-detail-slot" aria-live="polite"></div>
            </div>`;
        // no alert channel: Omnia finds vulnerabilities but cannot tell anyone (Admins)
        if (Omnia.alerts && Omnia.alerts.mountVulnNotice) Omnia.alerts.mountVulnNotice(state.root.querySelector('#vuln-alert-notice-slot'));
        // downloads off, or no e-mail for the warnings: a line each, with its settings button (session 20f)
        if (Omnia.vulnSetup) Omnia.vulnSetup.mount(state.root.querySelector('#vuln-setup-slot'), state.status);
        const slot = state.root.querySelector('#vuln-settings-slot');
        if (slot && Omnia.vuln.settings) Omnia.vuln.settings.mount(slot, state.status, reload);
        const detail = state.root.querySelector('#vuln-detail-slot');
        if (detail && state.selected && Omnia.vuln.detail) Omnia.vuln.detail.mount(detail, state.selected.kind, state.selected.id);
    }

    async function reload() {
        const [status, assets] = await Promise.all([
            Omnia.api.get('/api/vuln/status').catch(() => null),
            Omnia.api.get('/api/vuln/assets').catch(() => null)
        ]);
        state.status = status;
        state.assets = assets;
        state.error = !status || !assets;
        render();
    }

    function open(kind, id) {
        state.selected = { kind: String(kind), id: Number(id) };
        render();
        const detail = state.root && state.root.querySelector('#vuln-detail-slot');
        if (detail && typeof detail.scrollIntoView === 'function') detail.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    async function renderVulnView(container) {
        state.root = container;
        if (!(typeof window.canDo === 'function' && window.canDo('admin'))) {
            container.innerHTML = `<p class="vuln-banner vuln-banner-warn" role="alert">🔒 ${esc(t('vuln.admin_only'))}</p>`;
            return;
        }
        state.selected = null;
        state.status = null;
        state.assets = null;
        render();
        await reload();
    }

    Omnia.vuln.open = open;
    Omnia.vuln.reload = reload;
    window.renderVulnView = renderVulnView;
})(window);
