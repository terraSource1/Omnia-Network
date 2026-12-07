// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: the four numbers at the top of the Endpoint page (session 4m) and the
// list filters they open. Pure functions over data the page already loaded (no request here):
// - live agents: not revoked (Omnia.endpoint.agentList.group);
// - "Connected": live agents whose connection is "online";
// - "Offline": live agents whose connection is "offline" only; "not recent" (stale) is not counted,
//   it stays visible in the list with its own colour;
// - "To update": agents of GET /api/endpoint/agents/updates with an update available, macOS left
//   out (Macs are updated by hand, views/agent_updates.js says so in their row);
// - "With warnings": live agents whose security is not OK (posture warning or critical), with
//   suspicious files (scan hits of the agent or of the earlier agents folded under it), whose last
//   agent error is not "none", or with a duplicate name.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const SECURITY_NOT_OK = ['warning', 'critical'];
    const FILTERS = ['all', 'online', 'offline', 'alert'];

    function list() {
        return Omnia.endpoint.agentList;
    }

    function idOf(a) {
        const n = Number(a && a.id);
        return Number.isInteger(n) && n > 0 ? n : null;
    }

    function hasAgentError(a) {
        const e = a && a.health && a.health.last_error;
        return typeof e === 'string' && e !== '' && e !== 'none';
    }

    /// Ids of the agents with at least one suspicious file reported.
    function hitAgentIds(hits) {
        return new Set((Array.isArray(hits) ? hits : []).map(h => Number(h && h.agent_id)).filter(n => Number.isInteger(n) && n > 0));
    }

    /// Ids of the live agents "with warnings" (the owner's rule, 2026-11-19).
    function alertIds(all, hits) {
        const withHits = hitAgentIds(hits);
        const out = new Set();
        for (const g of list().group(all).groups) {
            const a = g.agent;
            const files = [a].concat(g.earlier).some(x => withHits.has(idOf(x)));
            if (SECURITY_NOT_OK.includes(a.posture_worst) || files || hasAgentError(a) || list().duplicateIds(a).length) out.add(idOf(a));
        }
        return out;
    }

    /// An agent of the updates list that Omnia can update and that has a newer signed version.
    function needsUpdate(u) {
        return !!(u && u.update_available && u.os !== 'macos');
    }

    /// Whether a live agent passes the PC list filter; `alerts` = alertIds(...).
    function matches(a, filter, alerts) {
        if (filter === 'online' || filter === 'offline') return list().connection(a) === filter;
        if (filter === 'alert') return !!(alerts && alerts.has(idOf(a)));
        return true;
    }

    /// The four numbers plus the live count; null where the data is not loaded yet.
    function counts(all, hits, updates) {
        const live = Array.isArray(all) ? list().group(all).groups.map(g => g.agent) : null;
        return {
            live: live ? live.length : null,
            online: live ? live.filter(a => list().connection(a) === 'online').length : null,
            offline: live ? live.filter(a => list().connection(a) === 'offline').length : null,
            alerts: live ? alertIds(all, hits).size : null,
            outdated: Array.isArray(updates) ? updates.filter(needsUpdate).length : null
        };
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.summary = { FILTERS, alertIds, needsUpdate, matches, counts };
})(window);
