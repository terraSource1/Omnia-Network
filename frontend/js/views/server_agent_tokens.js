// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Server area: the tokens of the Python server agent, one per server (threat model 2026-12-10,
// T-013), on the "All servers" page (views/servers_overview.js), Admin only. An Admin creates a
// token for one server id (shown this once; it writes no other server) and revokes it. The
// servers still on the shared AGENT_TOKEN get a "legacy token" badge on their card.
// GET/POST /api/server/agent-tokens, DELETE /api/server/agent-tokens/:id. Every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/server/agent-tokens';
    const state = { tokens: [], legacy: new Set(), created: null, slot: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function row(token) {
        const name = token.label || `#${token.id}`;
        const where = token.server_id ? t('server_tokens.bound', { id: token.server_id }) : t('server_tokens.unbound');
        return `<li class="srv-tok-row"><span class="srv-tok-name">${esc(name)}</span>
                <span class="srv-ov-muted">${esc(where)}</span>
                <button type="button" class="btn" data-on-click="Omnia.serverAgentTokens.revoke" data-args="${esc(JSON.stringify([Number(token.id)]))}">${esc(t('server_tokens.revoke'))}</button></li>`;
    }

    function createdBox() {
        if (!state.created) return '';
        return `<div class="srv-tok-created" role="status"><p>${esc(t('server_tokens.created'))}</p>
                <input type="text" id="srv-tok-value" class="panel-search-input" readonly autocomplete="off" spellcheck="false" value="${esc(state.created)}">
                <button type="button" class="btn" data-on-click="Omnia.serverAgentTokens.copy">${esc(t('server_tokens.copy'))}</button></div>`;
    }

    function legacyLine() {
        if (!state.legacy.size) return '';
        return `<p class="srv-ov-muted">${esc(t('server_tokens.legacy_list', { list: [...state.legacy].join(', ') }))}</p>`;
    }

    function render() {
        if (!state.slot || !state.slot.isConnected) return;
        const list = state.tokens.length
            ? `<ul class="srv-tok-list">${state.tokens.map(row).join('')}</ul>`
            : `<p class="srv-ov-muted">${esc(t('server_tokens.none'))}</p>`;
        state.slot.innerHTML = `<section class="srv-tok glass-panel">
                <h3>${esc(t('server_tokens.title'))}</h3>
                <p class="srv-ov-muted">${esc(t('server_tokens.intro'))}</p>
                ${createdBox()}
                <div class="srv-tok-form">
                    <input type="text" id="srv-tok-server" maxlength="100" autocomplete="off" spellcheck="false" required
                        placeholder="${esc(t('server_tokens.server_id'))}" aria-label="${esc(t('server_tokens.server_id'))}">
                    <input type="text" id="srv-tok-label" maxlength="80" autocomplete="off" spellcheck="false"
                        placeholder="${esc(t('server_tokens.label'))}" aria-label="${esc(t('server_tokens.label'))}">
                    <button type="button" class="btn primary" data-on-click="Omnia.serverAgentTokens.create">${esc(t('server_tokens.create'))}</button>
                </div>
                ${list}${legacyLine()}
            </section>`;
    }

    /// Reads the tokens (Admin only) into `slot`; `onChange()` when the legacy servers changed.
    async function refresh(slot, onChange) {
        if (!isAdmin()) return;
        if (slot) state.slot = slot;
        const answer = await Omnia.api.get(BASE, { orNull: true, background: true }).catch(() => null);
        if (!answer) return;
        const before = [...state.legacy].join('\n');
        state.tokens = Array.isArray(answer.tokens) ? answer.tokens : [];
        state.legacy = new Set((Array.isArray(answer.legacy_servers) ? answer.legacy_servers : []).map(String));
        render();
        if (before !== [...state.legacy].join('\n') && typeof onChange === 'function') onChange();
    }

    /// The refusal codes of POST, as messages.
    const CREATE_ERRORS = { server_id_required: 'server_tokens.server_required', server_bound_to_other_token: 'server_tokens.server_taken' };

    async function create() {
        const field = id => state.slot && state.slot.querySelector(id);
        const input = field('#srv-tok-label');
        const label = input ? String(input.value || '').trim().slice(0, 80) : '';
        const serverInput = field('#srv-tok-server');
        const serverId = serverInput ? String(serverInput.value || '').trim().slice(0, 100) : '';
        if (!serverId) {
            toast(t('server_tokens.server_required'), 'error');
            return;
        }
        const answer = await Omnia.api.post(BASE, { label, server_id: serverId }, { withStatus: true }).catch(() => null);
        if (!answer || !answer.ok || !answer.data || !answer.data.token) {
            const code = answer && answer.data && typeof answer.data.code === 'string' ? answer.data.code : '';
            toast(t(Object.prototype.hasOwnProperty.call(CREATE_ERRORS, code) ? CREATE_ERRORS[code] : 'server_tokens.error'), 'error');
            return;
        }
        state.created = String(answer.data.token);
        await refresh();
    }

    async function revoke(id) {
        const token = state.tokens.find(x => Number(x.id) === Number(id));
        if (!token) return;
        const ask = t('server_tokens.revoke_confirm', { name: token.label || `#${token.id}` });
        const ok = typeof window.showConfirmDialog === 'function' ? await window.showConfirmDialog(ask) : false;
        if (!ok) return;
        const answer = await Omnia.api.delete(`${BASE}/${Number(id)}`, undefined, { withStatus: true }).catch(() => null);
        toast(t(answer && answer.ok ? 'server_tokens.revoked' : 'server_tokens.error'), answer && answer.ok ? 'success' : 'error');
        state.created = null;
        await refresh();
    }

    async function copy() {
        const el = state.slot && state.slot.querySelector('#srv-tok-value');
        if (!el) return;
        try {
            await navigator.clipboard.writeText(el.value);
            toast(t('server_tokens.copied'), 'success');
        } catch (e) {
            if (typeof el.select === 'function') el.select();
        }
    }

    /// The card badge of a server that still reports with the shared token.
    function badge(server) {
        const legacy = server && server.source === 'node' && state.legacy.has(String(server.id));
        return legacy ? `<span class="srv-ov-badge srv-tok-legacy">${esc(t('server_tokens.legacy'))}</span>` : '';
    }

    Omnia.serverAgentTokens = { refresh, create, revoke, copy, badge, state };
})(window);
