// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: audit tab. The hash-chained log (append-only: every row carries the hash of the one
// before, so a changed or deleted row breaks the chain). GET audit?agent_id=&before_id=&limit= (at most
// 200 per page, newest first) and GET audit/verify → {intact, broken_at, rows}. The agent filter goes
// to the server, the kind filter applies to the rows already loaded. Details are small JSON objects
// written from agent data (hosts, tool names): escaped and cut. Not polled: "Refresh" reloads.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PAGE = 100;
    const DETAIL_MAX = 300;

    const state = {
        slot: null, rows: [], loaded: false, error: false, agentId: '', kind: '',
        more: false, verify: null, verifying: false
    };

    const ui = () => Omnia.agentShield.ui;
    const L = () => Omnia.agentShield.labels;
    const esc = value => ui().esc(value);
    const view = () => Omnia.agentShield.view;

    function detailText(row) {
        let detail = row.detail !== undefined ? row.detail : row.detail_json;
        if (typeof detail === 'string') {
            try { detail = JSON.parse(detail); } catch (e) { return ui().cut(detail, DETAIL_MAX); }
        }
        if (detail === null || detail === undefined) return '';
        if (typeof detail === 'object' && !Array.isArray(detail) && !Object.keys(detail).length) return '';
        return ui().cut(detail, DETAIL_MAX);
    }

    function row(r) {
        const detail = detailText(r);
        const agent = r.agent_id === null || r.agent_id === undefined ? '—' : (r.agent_name || view().agentName(r.agent_id));
        return `<tr>
            <td>${Number(r.id)}</td>
            <td>${esc(ui().when(r.at))}</td>
            <td>${esc(agent)}</td>
            <td>${esc(ui().label(L().AUDIT_KIND, r.kind))}</td>
            <td>${esc(r.actor || '')}</td>
            <td>${detail ? `<code class="as-wrap">${esc(detail)}</code>` : ''}</td>
        </tr>`;
    }

    function verifyHtml() {
        if (state.verifying) return `<p class="as-muted">${esc(t('agent_shield.audit.verifying'))}</p>`;
        const v = state.verify;
        if (!v) return '';
        if (v.error) return `<p class="as-banner as-banner-warn" role="alert">${esc(v.error)}</p>`;
        if (v.intact) return `<p class="as-banner as-banner-ok" role="status">${esc(t('agent_shield.audit.intact', { rows: Number(v.rows) || 0 }))}</p>`;
        return `<p class="as-banner as-banner-bad" role="alert">${esc(t('agent_shield.audit.broken', { id: Number(v.broken_at) || 0 }))}</p>`;
    }

    function tableHtml() {
        if (state.error) return `<p class="as-banner as-banner-warn" role="alert">${esc(t('agent_shield.audit.load_error'))}</p>`;
        if (!state.loaded) return `<p class="as-muted">${esc(t('loading'))}</p>`;
        const rows = state.kind ? state.rows.filter(r => r.kind === state.kind) : state.rows;
        if (!rows.length) return `<p class="as-muted">${esc(t('agent_shield.audit.empty'))}</p>`;
        const head = ['agent_shield.col.id', 'agent_shield.col.when', 'agent_shield.col.agent', 'agent_shield.col.kind_event', 'agent_shield.col.actor', 'agent_shield.col.detail']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const more = state.more ? `<button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.audit.older">${esc(t('agent_shield.audit.older'))}</button>` : '';
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${rows.map(row).join('')}</tbody></table></div>${more}`;
    }

    function filtersHtml() {
        const agents = view().agents().map(a => `<option value="${Number(a.id)}" ${String(a.id) === state.agentId ? 'selected' : ''}>${esc(a.name)}</option>`).join('');
        const kinds = Object.keys(L().AUDIT_KIND).map(k => `<option value="${esc(k)}" ${k === state.kind ? 'selected' : ''}>${esc(t(L().AUDIT_KIND[k]))}</option>`).join('');
        return `<div class="as-inline-form">
            <label><span>${esc(t('agent_shield.col.agent'))}</span><select data-on-change="Omnia.agentShield.audit.filterAgent" data-args='["$value"]'>
                <option value="">${esc(t('agent_shield.audit.all_agents'))}</option>${agents}</select></label>
            <label><span>${esc(t('agent_shield.col.kind_event'))}</span><select data-on-change="Omnia.agentShield.audit.filterKind" data-args='["$value"]'>
                <option value="">${esc(t('agent_shield.audit.all_kinds'))}</option>${kinds}</select></label>
            <button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.audit.reload">${esc(t('agent_shield.action.refresh'))}</button>
            <button type="button" class="btn btn-primary as-btn-small" data-on-click="Omnia.agentShield.audit.verify">${esc(t('agent_shield.audit.verify'))}</button>
        </div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <p class="as-muted">${esc(t('agent_shield.audit.help'))}</p>
            ${filtersHtml()}
            <div id="as-a-verify" aria-live="polite">${verifyHtml()}</div>
            <div id="as-a-table">${tableHtml()}</div>`;
    }

    function renderPart(id, html) {
        const el = state.slot && state.slot.querySelector(id);
        if (el) el.innerHTML = html;
    }

    async function load(beforeId) {
        const params = new URLSearchParams({ limit: String(PAGE) });
        if (state.agentId) params.set('agent_id', state.agentId);
        if (beforeId) params.set('before_id', String(beforeId));
        try {
            const data = await Omnia.api.get(`/api/agent-shield/audit?${params.toString()}`);
            const page = ui().listOf(data, 'rows');
            state.rows = beforeId ? state.rows.concat(page) : page;
            state.more = data && typeof data.has_more === 'boolean' ? data.has_more : page.length >= PAGE;
            state.error = false;
        } catch (e) {
            console.debug('Agent Shield audit not loaded', e);
            state.error = true;
        }
        state.loaded = true;
        renderPart('#as-a-table', tableHtml());
    }

    async function mount(slot) {
        state.slot = slot;
        state.loaded = false;
        state.verify = null;
        render();
        await load(null);
    }

    async function reload() {
        state.loaded = false;
        renderPart('#as-a-table', tableHtml());
        await load(null);
    }

    async function older() {
        const ids = state.rows.map(r => Number(r.id)).filter(Number.isFinite);
        if (!ids.length) return;
        await load(Math.min(...ids));
    }

    async function filterAgent(value) {
        state.agentId = /^\d+$/.test(String(value || '')) ? String(value) : '';
        await reload();
    }

    function filterKind(value) {
        state.kind = L().AUDIT_KIND[value] ? value : '';
        renderPart('#as-a-table', tableHtml());
    }

    async function verify() {
        if (state.verifying) return;
        state.verifying = true;
        renderPart('#as-a-verify', verifyHtml());
        try {
            const res = await Omnia.api.get(`/api/agent-shield/audit/verify`);
            state.verify = { intact: !!(res && res.intact), broken_at: res ? res.broken_at : null, rows: res ? res.rows : 0 };
        } catch (e) {
            console.debug('Agent Shield audit verify failed', e);
            state.verify = { error: ui().errorText(e) };
        }
        state.verifying = false;
        renderPart('#as-a-verify', verifyHtml());
    }

    Omnia.agentShield = Omnia.agentShield || {};
    // no `refresh`: the 5 s poll leaves the audit page where the Admin left it
    Omnia.agentShield.audit = { mount, reload, older, filterAgent, filterKind, verify };
})(window);
