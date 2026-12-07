// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Server area: the missing updates of an Omnia agent on its card of "All servers"
// (views/servers_overview.js). The overview answer carries no posture, so the posture of each agent
// card (GET /api/endpoint/agents/:id/posture, Read) is asked at most every 10 minutes: the agent
// itself searches for updates once a day (Windows Update, apt/dnf). Only the number of the
// `updates_pending` check is used, through Number().
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    const TTL_MS = 10 * 60 * 1000;
    // agent id -> { at, count }
    const cache = new Map();
    let pending = null;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    /// The missing updates in a posture answer ({ checks: [...] }), 0 when none or unknown.
    function countOf(posture) {
        const checks = posture && Array.isArray(posture.checks) ? posture.checks : [];
        const check = checks.find(c => c && (c.id || c.check_id) === 'updates_pending');
        const n = check ? Number(check.value) : NaN;
        return Number.isInteger(n) && n > 0 ? n : 0;
    }

    function agentId(server) {
        const id = server && server.source === 'agent' ? Number(server.id) : NaN;
        return Number.isInteger(id) && id > 0 ? id : null;
    }

    /// Reads the posture of the agent cards not read in the last 10 minutes; `onChange()` once
    /// a count changed. One round at a time: a refresh during a round waits for it.
    function refresh(servers, onChange) {
        if (pending) return pending;
        const now = Date.now();
        const ids = [...new Set((Array.isArray(servers) ? servers : []).map(agentId).filter(id => id !== null))]
            .filter(id => !cache.has(id) || now - cache.get(id).at > TTL_MS);
        if (!ids.length) return Promise.resolve();
        pending = Promise.all(ids.map(async id => {
            const posture = await Omnia.api.get(`${BASE}${id}/posture`, { orNull: true, background: true }).catch(() => null);
            const before = cache.get(id);
            const count = countOf(posture);
            cache.set(id, { at: Date.now(), count });
            return !before || before.count !== count;
        })).then(changed => {
            pending = null;
            if (changed.some(Boolean) && typeof onChange === 'function') onChange();
        });
        return pending;
    }

    function count(server) {
        const id = agentId(server);
        const entry = id === null ? null : cache.get(id);
        return entry ? entry.count : 0;
    }

    /// The card badge, empty when nothing is missing or the count is not known yet.
    function badge(server) {
        const n = count(server);
        return n > 0 ? `<span class="srv-ov-updates">${esc(t('endpoint.posture.updates_missing', { n }))}</span>` : '';
    }

    Omnia.serverUpdates = { refresh, count, countOf, badge };
})(window);
