// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: the table of Omnia agents drawn by views/endpoint_agents.js (whose
// Omnia.endpoint.agents handles every button). One row per live agent (session 4c, collaudo
// 2026-11-17: five old rows for one host confused the user):
// - the revoked agents of the same host (replaced by a re-enrolment, uninstalled or revoked) are
//   folded under its row, newest first, behind an "earlier agents" button;
// - revoked agents with no live agent of that name go to a "Retired agents" part, closed by default.
// What Revoke, Uninstall at next contact and Delete do is said in one line each above the table
// and on each button (matching endpoint_agents.rs and endpoint_agent_config.rs).
// Session 4m: the live rows follow the page filter (all, connected, offline, with warnings, rules in
// views/endpoint_summary.js) with a "shown n of m" line; "not recent" keeps its own colour (amber),
// "offline" is red; the duplicate-name notice is a closed part under the table.
// Hostnames, versions, addresses come from the PCs (attacker data): every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // literal key tables (the unused-key check reads keys as written)
    const BUNDLE_KEYS = {
        valid: 'endpoint.bundle.valid', missing: 'endpoint.bundle.missing',
        signature_invalid: 'endpoint.bundle.signature_invalid', outdated: 'endpoint.bundle.outdated'
    };
    const ERROR_KEYS = {
        none: 'endpoint.agent_error.none', server_unreachable: 'endpoint.agent_error.server_unreachable',
        token_rejected: 'endpoint.agent_error.token_rejected', bundle_signature_invalid: 'endpoint.agent_error.bundle_signature_invalid',
        bundle_downgrade_refused: 'endpoint.agent_error.bundle_downgrade_refused',
        bundle_download_failed: 'endpoint.agent_error.bundle_download_failed', scan_failed: 'endpoint.agent_error.scan_failed',
        eventlog_failed: 'endpoint.agent_error.eventlog_failed', software_failed: 'endpoint.agent_error.software_failed',
        queue_full: 'endpoint.agent_error.queue_full', certificate_refused: 'endpoint.agent_error.certificate_refused',
        other: 'endpoint.agent_error.other'
    };
    const CONNECTION_KEYS = { online: 'endpoint.agent.online', stale: 'endpoint.agent.stale', offline: 'endpoint.agent.offline' };
    const POSTURE_KEYS = {
        ok: 'endpoint.posture.state.ok', warning: 'endpoint.posture.state.warning',
        critical: 'endpoint.posture.state.critical', unknown: 'endpoint.posture.state.unknown'
    };
    const POSTURE_CLASS = { ok: 'endpoint-ok', warning: 'endpoint-warn', critical: 'endpoint-bad', unknown: 'endpoint-muted' };
    const OS_LABELS = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
    const COLUMNS = ['endpoint.col.host', 'endpoint.col.group', 'endpoint.col.os', 'endpoint.col.version', 'endpoint.col.last_seen',
        'endpoint.col.posture', 'endpoint.col.rules', 'endpoint.col.resources', 'endpoint.col.queue', 'endpoint.col.last_error', 'endpoint.col.actions'];
    // [button label, what it does]: the same lines above the table and on the buttons
    const HELP = {
        revoke: ['endpoint.agent.revoke', 'endpoint.agents.help.revoke'],
        uninstall: ['agent_config.uninstall.button', 'endpoint.agents.help.uninstall'],
        remove: ['endpoint.agent.delete', 'endpoint.agents.help.delete']
    };
    /// Fallback while the server does not send `connection`: the same thresholds as the server.
    const ONLINE_SECS = 15 * 60;
    const STALE_SECS = 24 * 3600;
    /// `revoked_by` of an agent that confirmed its uninstall (endpoint_agent_config.rs).
    const UNINSTALLED_BY = 'uninstalled';

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString();
    }

    function idOf(a) {
        const n = Number(a && a.id);
        return Number.isInteger(n) && n > 0 ? n : null;
    }

    function hostKey(a) {
        return String(a.hostname || '').trim().toLowerCase();
    }

    /// Id of the agent that replaced this one (re-enrolment of the same PC), or null.
    function replacedBy(a) {
        let id = a.replaced_by;
        if (id === null || id === undefined) {
            const m = /^replaced by agent (\d+)$/.exec(String(a.revoked_by || ''));
            id = m ? m[1] : null;
        }
        const n = Number(id);
        return id !== null && Number.isInteger(n) && n > 0 ? n : null;
    }

    /// The live agents, each with the revoked agents of its host (`earlier`, newest first), and the
    /// revoked agents no live agent stands for (`retired`). An agent replaced by another one goes
    /// under the live end of its replacement chain; otherwise under the newest live agent with the
    /// same hostname (case ignored).
    function group(all) {
        const list = (Array.isArray(all) ? all : []).filter(a => a && typeof a === 'object' && idOf(a));
        const byId = new Map(list.map(a => [idOf(a), a]));
        const groups = list.filter(a => !a.revoked).map(agent => ({ agent, earlier: [] }));
        const groupOf = new Map(groups.map(g => [idOf(g.agent), g]));
        const newestByHost = new Map();
        for (const g of groups) {
            const key = hostKey(g.agent);
            const best = newestByHost.get(key);
            if (key && (!best || idOf(g.agent) > idOf(best.agent))) newestByHost.set(key, g);
        }
        const retired = [];
        for (const a of list.filter(x => x.revoked)) {
            let owner = null;
            const seen = new Set([idOf(a)]);
            for (let next = replacedBy(a); next && !seen.has(next); next = replacedBy(byId.get(next) || {})) {
                seen.add(next);
                if (groupOf.has(next)) {
                    owner = groupOf.get(next);
                    break;
                }
                if (!byId.has(next)) break;
            }
            owner = owner || newestByHost.get(hostKey(a)) || null;
            (owner ? owner.earlier : retired).push(a);
        }
        const newestFirst = (x, y) => idOf(y) - idOf(x);
        groups.forEach(g => g.earlier.sort(newestFirst));
        retired.sort(newestFirst);
        return { groups, retired };
    }

    function connection(a) {
        if (CONNECTION_KEYS[a.connection]) return a.connection;
        const age = Date.now() / 1000 - Number(a.last_seen);
        if (!a.last_seen || !Number.isFinite(age)) return 'offline';
        return age <= ONLINE_SECS ? 'online' : age <= STALE_SECS ? 'stale' : 'offline';
    }

    function healthCells(a) {
        const h = a.health || {};
        const bundle = BUNDLE_KEYS[h.bundle_status] ? t(BUNDLE_KEYS[h.bundle_status]) : '—';
        const bundleClass = h.bundle_status === 'valid' ? '' : 'endpoint-bad';
        const ram = h.ram_mb == null ? '—' : `${Number(h.ram_mb).toFixed(1)} MB`;
        const cpu = h.cpu_percent == null ? '—' : `${Number(h.cpu_percent).toFixed(1)} %`;
        const err = ERROR_KEYS[h.last_error] ? t(ERROR_KEYS[h.last_error]) : '—';
        const errClass = !h.last_error || h.last_error === 'none' ? '' : 'endpoint-bad';
        const queue = h.queue_len == null ? '—' : `${Number(h.queue_len)}${Number(h.queue_dropped) > 0 ? ' / ' + t('endpoint.queue.dropped', { n: Number(h.queue_dropped) }) : ''}`;
        return `<td class="${bundleClass}">${esc(bundle)}<br><small>${esc(h.bundle_version || '')}</small></td>
            <td>${esc(ram)} · ${esc(cpu)}</td><td>${esc(queue)}</td><td class="${errClass}">${esc(err)}</td>`;
    }

    function postureCell(a) {
        const worst = POSTURE_KEYS[a.posture_worst] ? a.posture_worst : null;
        if (!worst) return `<td class="endpoint-muted">${esc(t('endpoint.posture.none'))}</td>`;
        return `<td class="${POSTURE_CLASS[worst]}">${esc(t(POSTURE_KEYS[worst]))}</td>`;
    }

    /// Why a revoked agent is retired: replaced (a link when that agent is listed), uninstalled, or revoked.
    function retiredText(a, byId) {
        const by = replacedBy(a);
        if (by) {
            const label = esc(t('endpoint.agent.replaced_by', { id: by }));
            return byId.has(by)
                ? `<button type="button" class="endpoint-link" data-on-click="Omnia.endpoint.agents.details" data-args="${args([by])}">${label}</button>`
                : label;
        }
        return a.revoked_by === UNINSTALLED_BY ? esc(t('endpoint.agent.uninstalled')) : null;
    }

    /// Ids of the other active agents with the same hostname and OS (security test 2026-11-16, M2):
    /// a re-enrolment without the earlier token revokes nothing, an Admin retires the wrong one.
    function duplicateIds(a) {
        if (a.revoked || !Array.isArray(a.possible_duplicates)) return [];
        return a.possible_duplicates.map(Number).filter(n => Number.isInteger(n) && n > 0);
    }

    function duplicateText(a) {
        const ids = duplicateIds(a);
        return ids.length ? `<span class="endpoint-bad">⚠ ${esc(t('endpoint.agent.duplicate', { ids: ids.join(', #') }))}</span>` : null;
    }

    function uninstallPending(a) {
        const at = Number(a.uninstall_requested_at);
        return !a.revoked && a.uninstall_requested_at != null && Number.isFinite(at) && at > 0 ? at : null;
    }

    function button(kind, cls, action, id, busy) {
        const [label, help] = HELP[kind];
        return `<button type="button" class="${cls}" ${busy} title="${esc(t(help))}" data-on-click="Omnia.endpoint.agents.${action}" data-args="${args([id])}">${esc(t(label))}</button>`;
    }

    function actionButtons(a, view) {
        const id = idOf(a);
        const details = `<button type="button" class="btn" data-on-click="Omnia.endpoint.agents.details" data-args="${args([id])}">${esc(t('endpoint.agent.details'))}</button>`;
        if (!view.admin) return details;
        const busy = view.busy ? 'disabled' : '';
        if (a.revoked) return details + button('remove', 'btn', 'remove', id, busy);
        const uninstall = uninstallPending(a)
            ? `<button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.agents.cancelUninstall" data-args="${args([id])}">${esc(t('agent_config.uninstall.cancel'))}</button>`
            : button('uninstall', 'btn btn-danger', 'uninstall', id, busy);
        return details + uninstall + button('revoke', 'btn btn-danger', 'revoke', id, busy);
    }

    /// One agent's row; `earlier` (live rows only): the number of folded revoked agents and whether they show.
    function renderRow(a, view, byId, earlier) {
        const conn = connection(a);
        const extra = a.revoked ? retiredText(a, byId) : duplicateText(a);
        const status = a.revoked ? t('endpoint.agent.revoked') : t(CONNECTION_KEYS[conn]);
        const dim = a.revoked || conn === 'offline';
        const connClass = a.revoked || conn === 'online' ? '' : conn === 'stale' ? 'endpoint-warn' : 'endpoint-bad';
        const os = OS_LABELS[a.os_family] || OS_LABELS[a.os] || a.os || '—';
        const pending = uninstallPending(a);
        const waiting = pending ? `<br><small class="endpoint-warn" role="status">${esc(t('agent_config.uninstall.requested', { when: when(pending) }))}</small>` : '';
        const fold = earlier && earlier.count
            ? `<br><button type="button" class="endpoint-link" aria-expanded="${earlier.open ? 'true' : 'false'}" data-on-click="Omnia.endpoint.agents.toggleHost" data-args="${args([idOf(a)])}">${earlier.open ? '▾' : '▸'} ${esc(t('endpoint.agents.earlier', { n: earlier.count }))}</button>`
            : '';
        const rowClass = [dim ? 'endpoint-dim' : '', a.revoked && earlier === null ? 'endpoint-earlier-row' : ''].filter(Boolean).join(' ');
        return `<tr class="${rowClass}">
            <td>${esc(a.hostname)} <small class="endpoint-muted">#${esc(idOf(a))}</small><br><small>${esc(a.last_ip)} · <span class="${connClass}">${esc(status)}</span>${extra ? ' · ' + extra : ''}</small>${waiting}${fold}</td>
            <td>${esc(a.group_name || t('endpoint.groups.none'))}</td>
            <td>${esc(os)}</td><td>${esc(a.agent_version || '—')}</td><td>${esc(when(a.last_seen))}</td>
            ${postureCell(a)}${healthCells(a)}<td><div class="endpoint-actions">${actionButtons(a, view)}</div></td></tr>`;
    }

    function table(rows) {
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    /// Closed under the table (session 4m); each row still says "duplicate" and counts as a warning.
    function renderDuplicatesWarning(live) {
        const hosts = [...new Set(live.filter(a => duplicateIds(a).length).map(a => String(a.hostname || '')))];
        if (!hosts.length) return '';
        return `<details class="endpoint-fold"><summary class="endpoint-bad">⚠ ${esc(t('endpoint.agents.duplicates_title', { n: hosts.length }))}</summary>
            <p class="endpoint-warning">${esc(t('endpoint.agents.duplicates_warning', { hosts: hosts.join(', ') }))}</p></details>`;
    }

    /// Whether the agent is in the chosen group: 'all', 'none' (no group) or a group id (views/endpoint_groups.js).
    function inGroup(agent, groupFilter) {
        if (!groupFilter || groupFilter === 'all') return true;
        const none = agent.group_id === null || agent.group_id === undefined;
        return groupFilter === 'none' ? none : String(agent.group_id) === String(groupFilter);
    }

    /// The live groups the page filters keep: the status filter (views/endpoint_summary.js) and the group filter.
    function filtered(groups, view) {
        const summary = Omnia.endpoint.summary;
        const byStatus = summary && view.filter && view.filter !== 'all' ? groups.filter(g => summary.matches(g.agent, view.filter, view.alerts)) : groups;
        return byStatus.filter(g => inGroup(g.agent, view.groupFilter));
    }

    /// What Revoke, Uninstall at next contact and Delete do: one line each (Admin only, they are Admin buttons).
    function renderHelp(view) {
        if (!view.admin) return '';
        const items = Object.values(HELP).map(([label, help]) => `<li><strong>${esc(t(label))}</strong>: ${esc(t(help))}</li>`).join('');
        return `<ul class="endpoint-muted endpoint-actions-help">${items}</ul>`;
    }

    function renderRetired(retired, view, byId) {
        if (!retired.length) return '';
        const open = !!view.showRetired;
        const head = `<button type="button" class="btn" aria-expanded="${open ? 'true' : 'false'}" data-on-click="Omnia.endpoint.agents.toggleRetired">${open ? '▾' : '▸'} ${esc(t('endpoint.agents.retired', { n: retired.length }))}</button>`;
        if (!open) return `<div class="endpoint-retired">${head}</div>`;
        return `<div class="endpoint-retired">${head}
            <p class="endpoint-muted">${esc(t('endpoint.agents.retired_note'))}</p>
            ${table(retired.map(a => renderRow(a, view, byId, undefined)).join(''))}</div>`;
    }

    /// The whole list part: heading with the live count, notes, the table and the retired agents.
    /// `view`: { admin, busy, openHosts (Set of live agent ids showing their earlier agents), showRetired,
    /// filter ('all', 'online', 'offline', 'alert'), alerts (Set of live agent ids with warnings),
    /// groupFilter ('all', 'none' or a group id) }.
    function html(all, view) {
        const { groups, retired } = group(all);
        const byId = new Map((Array.isArray(all) ? all : []).filter(a => a && idOf(a)).map(a => [idOf(a), a]));
        const openHosts = view.openHosts instanceof Set ? view.openHosts : new Set();
        const heading = `<h4>${esc(t('endpoint.agents.title', { n: groups.length }))}</h4>
            <p class="endpoint-muted">${esc(t('endpoint.agent.connection_note'))}</p>`;
        if (!groups.length && !retired.length) return `${heading}<p class="endpoint-muted">${esc(t('endpoint.agents.empty'))}</p>`;
        const shown = filtered(groups, view);
        const narrowed = (view.filter && view.filter !== 'all') || (view.groupFilter && view.groupFilter !== 'all');
        const count = narrowed ? `<p class="endpoint-muted">${esc(t('endpoint.filter.shown', { n: shown.length, total: groups.length }))}</p>` : '';
        const rows = shown.map(g => {
            const open = openHosts.has(idOf(g.agent));
            const own = renderRow(g.agent, view, byId, { count: g.earlier.length, open });
            return open ? own + g.earlier.map(a => renderRow(a, view, byId, null)).join('') : own;
        }).join('');
        let live = `<p class="endpoint-muted">${esc(t('endpoint.agents.empty'))}</p>`;
        if (groups.length) {
            const body = shown.length ? table(rows) : `<p class="endpoint-muted">${esc(t('endpoint.filter.empty'))}</p>`;
            live = `${count}${body}${renderDuplicatesWarning(groups.map(g => g.agent))}`;
        }
        return `${heading}${renderHelp(view)}${live}${renderRetired(retired, view, byId)}`;
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.agentList = { group, html, duplicateIds, replacedBy, connection };
})(window);
