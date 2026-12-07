// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Shield: view "Omnia Shield" (route "omnia-shield", session 12, virtual patching).
// Protects a vulnerable device until the real update is installed by reducing who can reach the
// vulnerable service. Omnia never blocks by itself: every protection is a proposal an Admin applies.
// GET /api/shield/candidates ("Da proteggere", scope-filtered, priority order from the server: exploited
// (KEV) > reachable > CVSS), GET /api/shield/protections (lifecycle, expiry, verification),
// GET /api/shield/attempts (traffic to a protected port from outside the allowed sources).
// Panels: proposal (shield_proposal.js), protections and attempts (shield_lists.js).
// Device names, CVE ids and catalogue references are attacker or feed data: escaped everywhere.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PAGE_SIZE = 25;
    const COLUMNS = ['shield.col.device', 'shield.col.cve', 'shield.col.priority', 'shield.col.measure', 'shield.col.state', 'shield.col.action'];
    // measure kinds of the catalogue (backend/rules/shield/)
    const KIND_KEYS = {
        restrict_port: 'shield.kind.restrict_port',
        block_port: 'shield.kind.block_port',
        disable_feature: 'shield.kind.disable_feature',
        segment: 'shield.kind.segment',
        monitor_only: 'shield.kind.monitor_only'
    };

    const state = {
        root: null, candidates: [], total: 0, offset: 0, loaded: false, error: false, selected: null
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    // seconds since the epoch or RFC 3339 text; '' when missing
    function when(value) {
        if (value === null || value === undefined || value === '') return '';
        const n = Number(value);
        const date = Number.isFinite(n) ? new Date(n * 1000) : new Date(String(value));
        if (Number.isNaN(date.getTime()) || date.getTime() <= 0) return '';
        return date.toLocaleString(window.currentLang || undefined);
    }

    // serde may send the measure kind as snake_case or PascalCase
    function kindOf(measure) {
        const raw = String((measure && measure.kind) || '');
        return raw.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase();
    }

    function kindLabel(measure) {
        const key = KIND_KEYS[kindOf(measure)];
        return key ? t(key) : t('shield.kind.unknown');
    }

    const TEXT_PARTS = ['title', 'why', 'side_effects'];

    // the catalogue's own texts for a measure (`<text_key>.title|why|side_effects` in the 5 locales);
    // a missing title falls back to the kind, a missing reason to the measure id
    function measureText(measure, part) {
        if (!measure) return '';
        const which = TEXT_PARTS.includes(part) ? part : 'why';
        const prefix = String(measure.text_key || '');
        const key = prefix ? `${prefix}.${which}` : '';
        const text = key ? t(key) : '';
        if (text && text !== key) return text;
        if (which === 'title') return kindLabel(measure);
        return which === 'why' ? String(measure.id || '') : '';
    }

    // [["tcp", 445], ...] or [{proto, port}] → "445/tcp, 139/tcp"
    function portsText(measure) {
        const ports = measure && Array.isArray(measure.ports) ? measure.ports : [];
        return ports.map(p => {
            const proto = Array.isArray(p) ? p[0] : (p && (p.proto || p.protocol));
            const port = Array.isArray(p) ? p[1] : (p && p.port);
            const n = Number(port);
            if (!Number.isInteger(n) || n < 1 || n > 65535) return '';
            return `${n}/${proto === 'udp' ? 'udp' : 'tcp'}`;
        }).filter(Boolean).join(', ');
    }

    // priority from facts, never from a raw number: exploited, reachable, CVSS
    function priorityBadges(c) {
        const out = [];
        if (c.kev) out.push(`<span class="sh-badge sh-badge-kev">${esc(t('shield.badge.exploited'))}</span>`);
        if (c.reachable === true) out.push(`<span class="sh-badge sh-badge-reach">${esc(t('shield.badge.reachable'))}</span>`);
        else if (c.reachable === false) out.push(`<span class="sh-badge sh-badge-ok">${esc(t('shield.badge.not_reachable'))}</span>`);
        else out.push(`<span class="sh-badge sh-badge-unknown" title="${esc(t('shield.badge.reach_unknown_hint'))}">${esc(t('shield.badge.reach_unknown'))}</span>`);
        const cvss = Number(c.cvss);
        if (c.cvss !== null && c.cvss !== undefined && Number.isFinite(cvss)) {
            const level = cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
            out.push(`<span class="sh-badge sh-cvss-${level}">CVSS ${esc(cvss.toFixed(1))}</span>`);
        }
        return out.join(' ');
    }

    function deviceLabel(c) {
        const name = c.name || c.asset_name || '';
        const ip = c.ip || '';
        return `${esc(name || ip || `${c.asset_kind || ''} #${c.asset_id}`)}${name && ip ? `<div class="sh-muted">${esc(ip)}</div>` : ''}`;
    }

    function keyOf(c) {
        return `${c.asset_kind}|${Number(c.asset_id)}|${String(c.cve || '').toUpperCase()}`;
    }

    function candidateRow(c, index) {
        const measure = Array.isArray(c.measures) && c.measures.length ? c.measures[0] : null;
        const lists = Omnia.shield.lists;
        const protection = lists ? lists.activeFor(c) : null;
        const stateCell = lists ? lists.stateBadge(protection) : '';
        const args = esc(JSON.stringify([index]));
        const action = isAdmin() && measure
            ? `<button type="button" class="btn sh-btn-small" data-on-click="Omnia.shield.view.propose" data-args="${args}">${esc(t(protection ? 'shield.action.open' : 'shield.action.propose'))}</button>`
            : '';
        const selected = state.selected && keyOf(state.selected) === keyOf(c) ? 'sh-row-selected' : '';
        return `<tr class="${selected}">
            <td>${deviceLabel(c)}</td>
            <td><code>${esc(c.cve)}</code></td>
            <td>${priorityBadges(c)}</td>
            <td>${measure ? `${esc(measureText(measure, 'title'))}<div class="sh-muted">${esc(kindLabel(measure))} · ${esc(portsText(measure))}</div>` : `<span class="sh-muted">${esc(t('shield.no_measure'))}</span>`}</td>
            <td>${stateCell}</td>
            <td>${action}</td>
        </tr>`;
    }

    function renderCandidates() {
        if (state.error) return `<p class="sh-banner sh-banner-warn" role="alert">${esc(t('shield.load_error'))}</p>`;
        if (!state.loaded) return `<p class="sh-muted">${esc(t('loading'))}</p>`;
        if (!state.candidates.length) return `<p class="sh-muted">${esc(t('shield.no_candidates'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.candidates.map(candidateRow).join('');
        return `<div class="sh-table-wrap"><table class="sh-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>
            ${Omnia.pager.render({ total: state.total, limit: PAGE_SIZE, offset: state.offset, action: 'Omnia.shield.view.page' })}`;
    }

    function render() {
        if (!state.root) return;
        state.root.innerHTML = `
            <div class="sh-view">
                <div class="sh-header">
                    <h2>🛡️ ${esc(t('shield.title'))}</h2>
                    <p class="sh-muted">${esc(t('shield.subtitle'))}</p>
                </div>
                <p class="sh-banner sh-banner-info" role="note">${esc(t('shield.never_auto'))}</p>
                <h3>${esc(t('shield.candidates_title'))}</h3>
                <p class="sh-muted">${esc(t('shield.candidates_hint'))}</p>
                <div id="sh-candidates-slot" aria-live="polite">${renderCandidates()}</div>
                <div id="sh-proposal-slot"></div>
                <div id="sh-protections-slot"></div>
                <div id="sh-attempts-slot"></div>
            </div>`;
        mountPanels();
    }

    function renderCandidatesOnly() {
        const slot = state.root && state.root.querySelector('#sh-candidates-slot');
        if (!slot) return render();
        slot.innerHTML = renderCandidates();
    }

    function mountPanels() {
        const root = state.root;
        if (!root) return;
        const proposal = root.querySelector('#sh-proposal-slot');
        if (proposal && Omnia.shield.proposal) Omnia.shield.proposal.mount(proposal, state.selected, reloadAll);
        const lists = Omnia.shield.lists;
        if (!lists) return;
        const protections = root.querySelector('#sh-protections-slot');
        if (protections) lists.mountProtections(protections);
        const attempts = root.querySelector('#sh-attempts-slot');
        if (attempts) lists.mountAttempts(attempts);
    }

    // one page of GET /api/shield/candidates ({candidates, total, limit, offset}, server order)
    async function loadCandidates() {
        try {
            const data = await Omnia.api.get(`/api/shield/candidates?limit=${PAGE_SIZE}&offset=${state.offset}`);
            state.candidates = data && Array.isArray(data.candidates) ? data.candidates : [];
            state.total = data && Number.isFinite(Number(data.total)) ? Number(data.total) : state.candidates.length;
            state.error = false;
        } catch (e) {
            console.debug('Shield candidates not loaded', e);
            state.candidates = [];
            state.total = 0;
            state.error = true;
        }
        state.loaded = true;
    }

    // after a proposal, an apply or a removal: lists and states change together
    async function reloadAll() {
        const lists = Omnia.shield.lists;
        await Promise.all([loadCandidates(), lists ? lists.load() : null]);
        render();
    }

    async function page(offset) {
        state.offset = Math.max(0, Number(offset) || 0);
        await loadCandidates();
        renderCandidatesOnly();
    }

    function propose(index) {
        const c = state.candidates[Number(index)];
        if (!c || !isAdmin()) return;
        state.selected = c;
        renderCandidatesOnly();
        const slot = state.root && state.root.querySelector('#sh-proposal-slot');
        const existing = Omnia.shield.lists ? Omnia.shield.lists.activeFor(c) : null;
        if (slot && Omnia.shield.proposal) Omnia.shield.proposal.mount(slot, c, reloadAll, existing);
        if (slot && typeof slot.scrollIntoView === 'function') slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function closeProposal() {
        state.selected = null;
        renderCandidatesOnly();
        const slot = state.root && state.root.querySelector('#sh-proposal-slot');
        if (slot) slot.innerHTML = '';
    }

    async function renderShieldView(container) {
        state.root = container;
        state.candidates = [];
        state.offset = 0;
        state.loaded = false;
        state.error = false;
        state.selected = null;
        render();
        await reloadAll();
    }

    Omnia.shield = Omnia.shield || {};
    Omnia.shield.view = {
        esc, when, isAdmin, kindOf, kindLabel, measureText, portsText, priorityBadges, keyOf,
        page, propose, closeProposal, reload: reloadAll
    };
    window.renderShieldView = renderShieldView;
})(window);
