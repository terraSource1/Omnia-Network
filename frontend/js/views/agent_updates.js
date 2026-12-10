// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: agent updates from Omnia (session 20b-conn C), below the agents list
// in views/endpoint_view.js. Admin only (the server enforces it too).
// GET /api/endpoint/agents/updates: the automatic updates switch (off by default), the signed
// release per platform and each agent's version, newest version, pending "update now" and last event.
// PUT /api/endpoint/agents/updates/settings {auto}, POST /api/endpoint/agents/:id/update ("update
// now"), GET /api/endpoint/agents/:id/update-history. Hostnames, versions and codes come from the
// PCs (attacker data): every value is escaped and codes are shown only through fixed key tables.
// Session 4m (tab "Aggiornamenti" of views/endpoint_view.js): a filter "all / to update" (the number
// "To update" at the top of the page sets it; the rule is Omnia.endpoint.summary.needsUpdate: macOS
// left out). Omnia does not update Macs: one older than the newest signed version says "update by
// hand" and has no "Update now". After each load the page counters are told.
// Threat T-014: each package also shows whether it carries a valid offline release signature
// (`release_signature`: valid / invalid / missing); an update installed without one is "done" with
// the warning code not_release_signed.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/endpoint/agents/';
    // literal key tables (the unused-key check reads keys as written)
    const EVENT_KEYS = {
        requested: 'agent_update.event.requested', offered: 'agent_update.event.offered', done: 'agent_update.event.done',
        failed: 'agent_update.event.failed', rolled_back: 'agent_update.event.rolled_back'
    };
    const EVENT_CLASS = { done: 'endpoint-ok', failed: 'endpoint-bad', rolled_back: 'endpoint-bad' };
    const NOT_RELEASE_SIGNED = 'not_release_signed';
    const RELEASE_SIG_KEYS = {
        valid: 'agent_update.release.release_signed', invalid: 'agent_update.release.release_sig_invalid',
        missing: 'agent_update.release.not_release_signed'
    };
    const RELEASE_SIG_CLASS = { valid: 'endpoint-ok', invalid: 'endpoint-bad', missing: 'endpoint-warn' };
    const DETAIL_KEYS = {
        manifest_signature_invalid: 'agent_update.detail.manifest_signature_invalid', manifest_invalid: 'agent_update.detail.manifest_invalid',
        wrong_platform: 'agent_update.detail.wrong_platform', not_newer: 'agent_update.detail.not_newer',
        download_failed: 'agent_update.detail.download_failed', package_too_large: 'agent_update.detail.package_too_large',
        sha256_mismatch: 'agent_update.detail.sha256_mismatch', package_signature_invalid: 'agent_update.detail.package_signature_invalid',
        binary_folder_not_writable: 'agent_update.detail.binary_folder_not_writable', new_binary_does_not_start: 'agent_update.detail.new_binary_does_not_start',
        swap_failed: 'agent_update.detail.swap_failed', new_binary_did_not_report: 'agent_update.detail.new_binary_did_not_report',
        new_binary_keeps_stopping: 'agent_update.detail.new_binary_keeps_stopping', new_binary_not_started: 'agent_update.detail.new_binary_not_started',
        rollback_failed: 'agent_update.detail.rollback_failed', other: 'agent_update.detail.other',
        release_signature_invalid: 'agent_update.detail.release_signature_invalid',
        release_signature_required: 'agent_update.detail.release_signature_required', not_release_signed: 'agent_update.detail.not_release_signed'
    };
    const ERROR_KEYS = { agent_update_not_available: 'agent_update.error.not_available', agent_up_to_date: 'agent_update.error.up_to_date' };
    const OS_LABELS = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
    const COLUMNS = ['agent_update.col.host', 'agent_update.col.version', 'agent_update.col.latest', 'agent_update.col.state',
        'agent_update.col.last', 'agent_update.col.actions'];

    const FILTER_KEYS = { all: 'endpoint.filter.all', outdated: 'endpoint.summary.outdated' };
    const MAC = 'macos';

    const state = { slot: null, data: null, status: 'loading', busy: false, history: null, filter: 'all' };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString();
    }

    function args(list) {
        return esc(JSON.stringify(list));
    }

    /// (major, minor, patch) as the server reads it (agent_update.rs parse_version), or null.
    function parseVersion(text) {
        const m = /^(\d{1,9})\.(\d{1,9})\.(\d{1,9})$/.exec(String(text || '').trim());
        return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
    }

    function isNewer(candidate, current) {
        const c = parseVersion(candidate);
        const o = parseVersion(current);
        if (!c || !o) return false;
        for (let i = 0; i < 3; i += 1) if (c[i] !== o[i]) return c[i] > o[i];
        return false;
    }

    /// A Mac older than the newest signed version of any platform: updated by hand, never from here.
    function macBehind(a) {
        if (!a || a.os !== MAC) return false;
        if (a.update_available) return true;
        const releases = (state.data && Array.isArray(state.data.releases) ? state.data.releases : []).filter(r => r && r.signed && r.version);
        return releases.some(r => isNewer(r.version, a.version));
    }

    function needsUpdate(a) {
        const summary = Omnia.endpoint && Omnia.endpoint.summary;
        return summary ? summary.needsUpdate(a) : !!(a && a.update_available && a.os !== MAC);
    }

    function osLabel(os) {
        return OS_LABELS[os] || os || '—';
    }

    function eventText(e) {
        if (!e || !EVENT_KEYS[e.event]) return '—';
        const detail = e.detail ? ` (${t(DETAIL_KEYS[e.detail] || DETAIL_KEYS.other)})` : '';
        return `${t(EVENT_KEYS[e.event], { from: e.from || '—', to: e.to || '—' })}${detail}`;
    }

    /// A done update without a release signature is a warning, not a plain success.
    function eventClass(e) {
        if (e && e.event === 'done' && e.detail === NOT_RELEASE_SIGNED) return 'endpoint-warn';
        return (e && EVENT_CLASS[e.event]) || '';
    }

    function releaseSigNote(r) {
        const status = RELEASE_SIG_KEYS[r.release_signature] ? r.release_signature : 'missing';
        return `<br><small class="${RELEASE_SIG_CLASS[status]}">${esc(t(RELEASE_SIG_KEYS[status]))}</small>`;
    }

    function renderReleases(releases) {
        const items = (releases || []).map(r => {
            const os = osLabel(r.os);
            if (r.signed) return `<li>${esc(t('agent_update.release.signed', { os, version: r.version }))}${releaseSigNote(r)}</li>`;
            if (r.package) return `<li class="endpoint-warn">${esc(t('agent_update.release.unsigned', { os }))}${releaseSigNote(r)}</li>`;
            return `<li class="endpoint-muted">${esc(t('agent_update.release.missing', { os }))}</li>`;
        }).join('');
        return `<ul class="agent-update-releases">${items}</ul>`;
    }

    function renderSwitch(auto) {
        return `<label class="endpoint-toggle"><input type="checkbox" id="agent-update-auto" ${auto ? 'checked' : ''} ${state.busy ? 'disabled' : ''}
                data-on-change="Omnia.endpoint.updates.toggleAuto"> ${esc(t('agent_update.auto_label'))}</label>
            <p class="endpoint-muted">${esc(t('agent_update.auto_note'))}</p>`;
    }

    function stateCell(a) {
        if (macBehind(a)) return `<td class="endpoint-warn">${esc(t('agent_update.state.manual'))}<br><small>${esc(t('agent_update.state.manual_help'))}</small></td>`;
        if (a.requested) return `<td class="endpoint-warn">${esc(t('agent_update.state.requested', { when: when(a.requested.at) }))}</td>`;
        if (a.update_available) return `<td class="endpoint-warn">${esc(t('agent_update.state.available'))}</td>`;
        if (a.latest && a.version) return `<td class="endpoint-ok">${esc(t('agent_update.state.current'))}</td>`;
        return `<td class="endpoint-muted">${esc(t('agent_update.state.unknown'))}</td>`;
    }

    function renderRow(a) {
        const last = a.last_event;
        const lastCell = last
            ? `<td class="${eventClass(last)}">${esc(eventText(last))}<br><small>${esc(when(last.at))}</small></td>`
            : '<td class="endpoint-muted">—</td>';
        const update = a.update_available && !a.requested && a.os !== MAC
            ? `<button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.endpoint.updates.updateNow" data-args="${args([a.id])}">${esc(t('agent_update.update_now'))}</button>`
            : '';
        const history = `<button type="button" class="btn" data-on-click="Omnia.endpoint.updates.showHistory" data-args="${args([a.id])}">${esc(t('agent_update.history'))}</button>`;
        return `<tr><td>${esc(a.hostname)}<br><small>${esc(osLabel(a.os))}</small></td><td>${esc(a.version || '—')}</td>
            <td>${esc(a.latest || '—')}</td>${stateCell(a)}${lastCell}<td><div class="endpoint-actions">${update}${history}</div></td></tr>`;
    }

    function renderChips() {
        return `<div class="endpoint-chips" role="group" aria-label="${esc(t('agent_update.filter.label'))}">${Object.entries(FILTER_KEYS).map(([f, key]) =>
            `<button type="button" class="endpoint-chip" aria-pressed="${state.filter === f ? 'true' : 'false'}"
                data-on-click="Omnia.endpoint.updates.setFilter" data-args="${args([f])}">${esc(t(key))}</button>`).join('')}</div>`;
    }

    function renderAgents(agents) {
        if (!agents.length) return `<p class="endpoint-muted">${esc(t('agent_update.empty'))}</p>`;
        const shown = state.filter === 'outdated' ? agents.filter(needsUpdate) : agents;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const table = shown.length
            ? `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${shown.map(renderRow).join('')}</tbody></table></div>`
            : `<p class="endpoint-muted">${esc(t('agent_update.filter.empty'))}</p>`;
        return `${renderChips()}${table}`;
    }

    function renderHistory() {
        const h = state.history;
        if (!h) return '';
        const rows = h.events.length
            ? `<ul class="agent-update-history">${h.events.map(e => `<li class="${eventClass(e)}">${esc(when(e.at))} · ${esc(eventText(e))}${e.actor && e.event === 'requested' ? ' · ' + esc(e.actor) : ''}</li>`).join('')}</ul>`
            : `<p class="endpoint-muted">${esc(t('agent_update.history_empty'))}</p>`;
        return `<div class="agent-update-history-box" role="region" aria-label="${esc(t('agent_update.history_title', { host: h.hostname }))}">
            <h5>${esc(t('agent_update.history_title', { host: h.hostname }))}</h5>${rows}
            <button type="button" class="btn" data-on-click="Omnia.endpoint.updates.closeHistory">${esc(t('agent_update.history_close'))}</button></div>`;
    }

    function render() {
        if (!state.slot) return;
        if (!isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        let body;
        if (state.status === 'loading') body = `<p>${esc(t('loading'))}</p>`;
        else if (state.status === 'forbidden') body = `<p class="endpoint-muted">🔒 ${esc(t('endpoint.admin_only_view'))}</p>`;
        else if (state.status !== 'ok' || !state.data) body = `<p class="endpoint-bad" role="alert">${esc(t('agent_update.load_error'))}</p>`;
        else {
            body = `${renderReleases(state.data.releases)}${renderSwitch(!!state.data.auto)}
                ${renderAgents(Array.isArray(state.data.agents) ? state.data.agents : [])}${renderHistory()}`;
        }
        state.slot.innerHTML = `
            <section class="glass-panel endpoint-section">
                <div class="endpoint-section-head">
                    <h3>${esc(t('agent_update.heading'))}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.updates.load">${esc(t('endpoint.refresh'))}</button>
                </div>
                <p class="endpoint-muted">${esc(t('agent_update.intro'))}</p>
                <div aria-live="polite">${body}</div>
            </section>`;
    }

    async function load() {
        if (!isAdmin()) return render();
        const answer = await Omnia.api.get(BASE + 'updates', { withStatus: true }).catch(() => null);
        state.status = answer && answer.ok ? 'ok' : answer && answer.status === 403 ? 'forbidden' : 'error';
        state.data = answer && answer.ok ? answer.data : null;
        render();
        if (Omnia.endpoint.page && typeof Omnia.endpoint.page.changed === 'function') Omnia.endpoint.page.changed();
    }

    /// "all" or "outdated": from the chips or from the number "To update" at the top of the page.
    function setFilter(filter) {
        state.filter = Object.prototype.hasOwnProperty.call(FILTER_KEYS, filter) ? filter : 'all';
        render();
    }

    async function run(task, failKey) {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        render();
        try {
            await task();
        } catch (e) {
            console.debug('Agent updates: request failed', e);
            const key = e && ERROR_KEYS[e.code];
            if (!e || e.status !== 403) toast(t(key || failKey), 'error');
        }
        state.busy = false;
        await load();
    }

    function toggleAuto() {
        const box = state.slot && state.slot.querySelector('#agent-update-auto');
        const auto = !!(box && box.checked);
        return run(async () => {
            await Omnia.api.put(BASE + 'updates/settings', { auto });
            toast(t(auto ? 'agent_update.auto_on' : 'agent_update.auto_off'), 'success');
        }, 'agent_update.save_error');
    }

    async function updateNow(id) {
        const agent = state.data && (state.data.agents || []).find(a => Number(a.id) === Number(id));
        if (!agent) return;
        const message = t('agent_update.confirm', { host: agent.hostname, to: agent.latest || '—' });
        if (!(await window.showConfirmDialog({ message }))) return;
        return run(async () => {
            await Omnia.api.post(`${BASE}${Number(id)}/update`, {});
            toast(t('agent_update.requested_done'), 'success');
        }, 'agent_update.request_error');
    }

    async function showHistory(id) {
        const agent = state.data && (state.data.agents || []).find(a => Number(a.id) === Number(id));
        if (!agent || !isAdmin()) return;
        try {
            const answer = await Omnia.api.get(`${BASE}${Number(id)}/update-history`);
            state.history = { hostname: agent.hostname, events: Array.isArray(answer && answer.events) ? answer.events : [] };
        } catch (e) {
            console.debug('Agent updates: history not loaded', e);
            toast(t('agent_update.load_error'), 'error');
            return;
        }
        render();
    }

    function closeHistory() {
        state.history = null;
        render();
    }

    function mount(slot) {
        state.slot = slot;
        state.status = 'loading';
        state.history = null;
        state.filter = 'all';
        if (!isAdmin()) {
            render();
            return;
        }
        render();
        return load();
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.updates = { mount, load, toggleAuto, updateNow, showHistory, closeHistory, setFilter, isNewer, state };
})(window);
