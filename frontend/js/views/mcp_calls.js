// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// External AI agents (MCP, session 19c, part D): the call log of one agent, newest first, paged
// with "Load more", in the shared dialog. The sanitiser's flags (texts from scanned devices that
// looked like instructions for an AI agent and were hidden from the agent) show as a badge.
//   GET /api/mcp/calls?token_id=&before_id=&limit=   {calls: [{id, at, token_id, token_name, method, tool, outcome, flags, duration_ms, ip}], next_before_id}
// Tool names, flags and addresses are shown escaped; a flag carries a field path and a rule, never the text.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PAGE_SIZE = 50;
    const L = () => Omnia.mcp.labels;
    const esc = (value) => L().esc(value);
    const state = { tokenId: null, name: '', calls: [], next: null, loading: false, error: false, seq: 0 };

    function url(beforeId) {
        const params = new URLSearchParams();
        params.set('token_id', String(state.tokenId));
        params.set('limit', String(PAGE_SIZE));
        if (beforeId) params.set('before_id', String(beforeId));
        return '/api/mcp/calls?' + params.toString();
    }

    function toolText(call) {
        if (!call.tool) return String(call.method || '');
        const tool = (Omnia.mcp.settings.state.tools || []).find(item => item.name === call.tool) || { name: call.tool };
        return L().toolName(tool);
    }

    // a flag is "rule" or {path, rule}
    function flagRules(flags) {
        return (Array.isArray(flags) ? flags : [])
            .map(flag => (flag && typeof flag === 'object' ? flag.rule : flag))
            .filter(rule => rule !== null && rule !== undefined && rule !== '')
            .map(String);
    }

    function flagsHtml(call) {
        const list = Array.isArray(call.flags) ? call.flags : [];
        if (!list.length) return '';
        const rules = Array.from(new Set(flagRules(list))).join(', ');
        return `<span class="mcp-badge mcp-badge-flag" title="${esc(t('mcp.calls.flags_help', { rules }))}">⚠️ ${esc(t('mcp.calls.flags', { count: list.length }))}</span>`;
    }

    function rowHtml(call) {
        const outcome = String(call.outcome || '');
        return `
            <tr>
                <td class="mcp-nowrap">${esc(L().formatTime(call.at))}</td>
                <td>${esc(toolText(call))}</td>
                <td><span class="mcp-badge mcp-outcome-${esc(outcome === 'ok' ? 'ok' : 'other')}">${esc(L().outcomeText(outcome))}</span></td>
                <td>${flagsHtml(call)}</td>
                <td class="mcp-num">${esc(t('mcp.calls.duration_ms', { ms: Number(call.duration_ms) || 0 }))}</td>
                <td class="mcp-nowrap">${esc(call.ip)}</td>
            </tr>`;
    }

    function bodyHtml() {
        if (state.error) return `<p class="mcp-error" role="alert">${esc(t('mcp.calls.load_error'))}</p>`;
        if (!state.calls.length) return `<p class="mcp-hint">${esc(t(state.loading ? 'loading' : 'mcp.calls.empty'))}</p>`;
        return `
            <div class="mcp-table-wrap">
                <table class="mcp-table">
                    <thead><tr>
                        <th>${esc(t('mcp.calls.col.time'))}</th>
                        <th>${esc(t('mcp.calls.col.tool'))}</th>
                        <th>${esc(t('mcp.calls.col.outcome'))}</th>
                        <th>${esc(t('mcp.calls.col.flags'))}</th>
                        <th>${esc(t('mcp.calls.col.duration'))}</th>
                        <th>${esc(t('mcp.calls.col.ip'))}</th>
                    </tr></thead>
                    <tbody>${state.calls.map(rowHtml).join('')}</tbody>
                </table>
            </div>
            ${state.next ? `<div class="mcp-more"><button type="button" class="panel-btn" ${state.loading ? 'disabled' : ''} data-on-click="Omnia.mcp.calls.loadMore">${esc(t('mcp.calls.load_more'))}</button></div>` : ''}`;
    }

    function html() {
        return `
            <div class="mcp-dialog mcp-calls">
                <h3>📜 ${esc(t('mcp.calls.title', { name: state.name }))}</h3>
                ${bodyHtml()}
                <div class="mcp-dialog-actions">
                    <button type="button" class="panel-btn primary" data-on-click="hideModalOverlay">${esc(t('close'))}</button>
                </div>
            </div>`;
    }

    function render() {
        const content = document.getElementById('modal-content-area');
        if (content && state.tokenId !== null) content.innerHTML = html();
    }

    async function fetchPage(beforeId) {
        const data = await Omnia.api.get(url(beforeId), { orNull: true });
        if (!data) throw new Error('calls');
        return { calls: Array.isArray(data.calls) ? data.calls : [], next: data.next_before_id || null };
    }

    async function open(id) {
        const token = (Omnia.mcp.settings.state.tokens || []).find(row => Number(row.id) === Number(id));
        const overlay = document.getElementById('modal-overlay');
        if (!token || !overlay) return;
        const seq = ++state.seq;
        Object.assign(state, { tokenId: Number(token.id), name: String(token.name || ''), calls: [], next: null, loading: true, error: false });
        render();
        overlay.style.display = 'flex';
        try {
            const page = await fetchPage(null);
            if (seq !== state.seq) return;
            state.calls = page.calls;
            state.next = page.next;
        } catch (e) {
            if (seq !== state.seq) return;
            state.error = true;
        }
        state.loading = false;
        render();
    }

    async function loadMore() {
        if (state.loading || !state.next) return;
        const seq = state.seq;
        state.loading = true;
        render();
        try {
            const page = await fetchPage(state.next);
            if (seq !== state.seq) return;
            const known = new Set(state.calls.map(call => Number(call.id)));
            state.calls = state.calls.concat(page.calls.filter(call => !known.has(Number(call.id))));
            state.next = page.next;
        } catch (e) {
            if (seq !== state.seq) return;
            L().toast(t('mcp.calls.load_error'), 'error');
        }
        state.loading = false;
        render();
    }

    Omnia.mcp = Omnia.mcp || {};
    Omnia.mcp.calls = { open, loadMore, html, state };
})(window);
