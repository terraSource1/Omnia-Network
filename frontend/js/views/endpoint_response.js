// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: "Active response" in the detail panel of one agent (opened from
// views/endpoint_agent_detail.js). GET /api/endpoint/agents/:id/response shows the last state the
// agent reported (off, or on with its method and the firewalls it found), the active blocks with
// an Unblock button, the addresses the agent refused and a form to block an address for 1 h, 24 h,
// 7 d or 30 d (POST .../response/blocks). Admin only: the server checks every change again and
// audits it; its refusal codes are shown as texts. Every value comes from the agent or the
// network and is escaped. Nothing here blocks anything by itself: proposals are confirmed in the
// Autopilot log.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    // literal key tables (the unused-key check reads keys as written)
    const METHOD_KEYS = {
        nftables: 'endpoint.response.method.nftables', crowdsec: 'endpoint.response.method.crowdsec',
        windows_firewall: 'endpoint.response.method.windows_firewall', none: 'endpoint.response.method.none'
    };
    const REFUSED_KEYS = {
        protected_lan: 'endpoint.response.refused.protected_lan', protected_server: 'endpoint.response.refused.protected_server',
        own_address: 'endpoint.response.refused.own_address', gateway: 'endpoint.response.refused.gateway',
        dns: 'endpoint.response.refused.dns', admin_session: 'endpoint.response.refused.admin_session',
        local_never_block: 'endpoint.response.refused.local_never_block', limit: 'endpoint.response.refused.limit',
        invalid: 'endpoint.response.refused.invalid', expired: 'endpoint.response.refused.expired'
    };
    const ERROR_KEYS = {
        no_permission: 'endpoint.response.error.no_permission', nft_missing: 'endpoint.response.error.nft_missing',
        firewall_off: 'endpoint.response.error.firewall_off', apply_failed: 'endpoint.response.error.apply_failed'
    };
    const CHANGE_KEYS = {
        bad_duration: 'endpoint.response.change.bad_duration', invalid: 'endpoint.response.change.invalid',
        protected_lan: 'endpoint.response.change.protected_lan', protected_server: 'endpoint.response.change.protected_server',
        own_address: 'endpoint.response.change.own_address', already_blocked: 'endpoint.response.change.already_blocked',
        too_many_blocks: 'endpoint.response.change.too_many_blocks', agent_revoked: 'endpoint.response.change.agent_revoked',
        agent_not_found: 'endpoint.response.change.agent_not_found', block_not_found: 'endpoint.response.change.block_not_found'
    };
    // the duration choices: minutes, then the text key
    const DURATIONS = [
        [60, 'endpoint.response.duration.h1'], [1440, 'endpoint.response.duration.d1'],
        [10080, 'endpoint.response.duration.d7'], [43200, 'endpoint.response.duration.d30']
    ];
    const DEFAULT_MINUTES = 1440;
    const REASON_MAX_CHARS = 120;

    const state = { slot: null, id: null, status: 'idle', data: null, busy: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function when(secs) {
        const n = Number(secs);
        return Number.isFinite(n) && n > 0 ? new Date(n * 1000).toLocaleString() : '—';
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function listOf(value) {
        return Array.isArray(value) ? value : [];
    }

    function renderLocal(report) {
        const off = `<p class="endpoint-muted">${esc(t('endpoint.response.off'))}</p>
            <p class="endpoint-muted"><small>${esc(t('endpoint.response.off_hint'))}</small></p>`;
        if (!report) return `<p class="endpoint-muted">${esc(t('endpoint.response.no_report'))}</p>`;
        const failure = ERROR_KEYS[report.error] ? `<p class="endpoint-bad" role="alert">${esc(t(ERROR_KEYS[report.error]))}</p>` : '';
        if (report.enabled !== true) return off + failure;
        const method = METHOD_KEYS[report.method] ? t(METHOD_KEYS[report.method]) : t(METHOD_KEYS.none);
        const found = listOf(report.detected).map(name => esc(name)).join(', ') || '—';
        return `<p>${esc(t('endpoint.response.on', { method }))}</p>
            <dl class="endpoint-facts">
                <div><dt>${esc(t('endpoint.response.found'))}</dt><dd>${found}</dd></div>
                <div><dt>${esc(t('endpoint.response.checked'))}</dt><dd>${esc(when(report.received_at))}</dd></div>
            </dl>${failure}`;
    }

    function renderBlocks(blocks) {
        if (!blocks.length) return `<p class="endpoint-muted">${esc(t('endpoint.response.blocks_empty'))}</p>`;
        const rows = blocks.map(b => {
            const lift = isAdmin()
                ? `<button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.endpoint.response.unblock" data-args="${esc(JSON.stringify([Number(b.id)]))}">${esc(t('endpoint.response.unblock'))}</button>`
                : '';
            return `<tr><td>${esc(b.ip)}</td><td>${esc(when(b.until))}</td><td>${esc(b.reason)}</td><td>${esc(b.created_by)}</td><td>${lift}</td></tr>`;
        }).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>
            <th scope="col">${esc(t('endpoint.response.col.ip'))}</th><th scope="col">${esc(t('endpoint.response.col.until'))}</th>
            <th scope="col">${esc(t('endpoint.response.col.reason'))}</th><th scope="col">${esc(t('endpoint.response.col.who'))}</th>
            <th scope="col"></th></tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function renderRefused(refused) {
        const items = listOf(refused).filter(r => REFUSED_KEYS[r.reason]).map(r => `<li>${esc(r.ip)}: ${esc(t(REFUSED_KEYS[r.reason]))}</li>`).join('');
        return items ? `<p><strong>${esc(t('endpoint.response.refused_title'))}</strong></p><ul class="endpoint-list">${items}</ul>` : '';
    }

    function renderForm() {
        if (!isAdmin()) return '';
        const busy = state.busy ? 'disabled' : '';
        const options = DURATIONS.map(([minutes, key]) => `<option value="${minutes}"${minutes === DEFAULT_MINUTES ? ' selected' : ''}>${esc(t(key))}</option>`).join('');
        return `<div class="endpoint-actions endpoint-response-form">
            <label>${esc(t('endpoint.response.ip_label'))}
                <input type="text" id="endpoint-response-ip" autocomplete="off" spellcheck="false" maxlength="45" ${busy}>
            </label>
            <label>${esc(t('endpoint.response.duration_label'))}
                <select id="endpoint-response-minutes" ${busy}>${options}</select>
            </label>
            <label>${esc(t('endpoint.response.reason_label'))}
                <input type="text" id="endpoint-response-reason" autocomplete="off" maxlength="${REASON_MAX_CHARS}" ${busy}>
            </label>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.response.block" data-args="${esc(JSON.stringify([state.id]))}">${esc(t('endpoint.response.block'))}</button>
        </div>`;
    }

    function render() {
        if (!state.slot || state.status === 'idle') return;
        let body;
        if (state.status === 'loading') body = `<p>${esc(t('loading'))}</p>`;
        else if (state.status === 'error') body = `<p class="endpoint-bad" role="alert">${esc(t('endpoint.response.load_error'))}</p>`;
        else {
            const data = state.data;
            body = `<p class="endpoint-muted">${esc(t('endpoint.response.intro'))}</p>
                ${renderLocal(data.state)}
                <h5>${esc(t('endpoint.response.blocks_title', { n: data.blocks.length, max: data.limits.max_blocks }))}</h5>
                ${renderBlocks(data.blocks)}
                ${renderRefused(data.state && data.state.refused)}
                ${data.revoked ? `<p class="endpoint-bad">${esc(t('endpoint.response.change.agent_revoked'))}</p>` : renderForm()}`;
        }
        state.slot.innerHTML = `<section class="endpoint-section" aria-live="polite">
            <h4>${esc(t('endpoint.response.title'))}</h4>${body}</section>`;
    }

    async function load(agentId) {
        const res = await Omnia.api.get(`${BASE}${agentId}/response`, { withStatus: true }).catch(() => null);
        if (state.id !== agentId) return;
        const ok = res && res.ok && res.data && typeof res.data === 'object';
        state.status = ok ? 'ok' : 'error';
        state.data = ok ? { ...res.data, blocks: listOf(res.data.blocks), limits: res.data.limits || {} } : null;
        render();
    }

    /// Opens (or refreshes) the section in `slot` for agent `agentId`.
    function openAgent(slot, agentId) {
        const id = Number(agentId);
        if (!slot || !Number.isInteger(id) || id <= 0) return;
        Object.assign(state, { slot, id, status: 'loading', data: null });
        render();
        load(id);
    }

    function failure(res, fallbackKey) {
        if (res && res.status === 403) return;
        const code = res && res.data && (res.data.code || res.data.detail);
        toast(CHANGE_KEYS[code] ? t(CHANGE_KEYS[code]) : t(fallbackKey), 'error');
    }

    /// Runs one change, then reloads the section so the blocks show what the server now holds.
    async function change(task, okKey, failKey) {
        if (!isAdmin() || state.busy || state.id === null) return false;
        state.busy = true;
        render();
        const res = await task().catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            toast(t(okKey), 'success');
            openAgent(state.slot, state.id);
            return true;
        }
        failure(res, failKey);
        render();
        return false;
    }

    function inputValue(selector) {
        const box = state.slot && state.slot.querySelector(selector);
        return box ? String(box.value || '') : '';
    }

    /// The form's address, duration and reason; the server checks all three.
    function block(agentId) {
        const ip = inputValue('#endpoint-response-ip').trim();
        const minutes = Number(inputValue('#endpoint-response-minutes'));
        const reason = inputValue('#endpoint-response-reason').trim().slice(0, REASON_MAX_CHARS);
        if (!ip) {
            toast(t('endpoint.response.change.invalid'), 'error');
            return Promise.resolve(false);
        }
        const payload = { ip, duration_minutes: minutes };
        if (reason) payload.reason = reason;
        return change(() => Omnia.api.post(`${BASE}${Number(agentId)}/response/blocks`, payload, { withStatus: true }), 'endpoint.response.saved', 'endpoint.response.save_error');
    }

    /// Lifts one active block (a confirmation first; the server audits it).
    async function unblock(blockId) {
        if (!isAdmin() || state.id === null) return false;
        const ok = await window.showConfirmDialog({ message: t('endpoint.response.unblock_confirm'), variant: 'danger' });
        if (!ok) return false;
        return change(() => Omnia.api.delete(`${BASE}${state.id}/response/blocks/${Number(blockId)}`, {}, { withStatus: true }), 'endpoint.response.lifted', 'endpoint.response.save_error');
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.response = { openAgent, block, unblock, state };
})(window);
