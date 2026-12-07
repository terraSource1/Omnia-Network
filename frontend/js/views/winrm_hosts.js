// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: Windows PCs checked without an agent over WinRM (part of views/endpoint_view.js).
// GET /api/winrm/hosts lists each PC with its last antivirus status or the error of its last check
// (never an "OK" for a check that could not run). Admin only (the server enforces it too): check now,
// start a Defender quick/full scan, trust the presented certificate, edit (views/winrm_form.js),
// remove, and the settings (PUT /api/winrm/settings); "Prepare a PC" opens views/winrm_prepare.js.
// The top of the section explains the choice between the Omnia agent and this check without agent.
// Names, antivirus names, threat names and file paths come from the PCs (attacker data): everything is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/winrm/';
    // literal key tables (the unused-key check reads keys as written)
    const ERROR_KEYS = {
        target_not_allowed: 'winrm.error.target_not_allowed', dns_failed: 'winrm.error.dns_failed',
        winrm_refused: 'winrm.error.winrm_refused', no_route: 'winrm.error.no_route',
        firewall_blocked: 'winrm.error.firewall_blocked', pc_unreachable: 'winrm.error.pc_unreachable',
        certificate_invalid: 'winrm.error.certificate_invalid', certificate_changed: 'winrm.error.certificate_changed',
        tls_failed: 'winrm.error.tls_failed', wrong_credentials: 'winrm.error.wrong_credentials',
        credentials_unreadable: 'winrm.error.credentials_unreadable',
        access_denied: 'winrm.error.access_denied', timeout: 'winrm.error.timeout', winrm_fault: 'winrm.error.winrm_fault',
        defender_unavailable: 'winrm.error.defender_unavailable', bad_response: 'winrm.error.bad_response',
        interrupted: 'winrm.error.interrupted', winrm_disabled: 'winrm.error.winrm_disabled'
    };
    const FINDING_KEYS = {
        defender_off: 'winrm.finding.defender_off', realtime_off: 'winrm.finding.realtime_off',
        signatures_old: 'winrm.finding.signatures_old', other_av_outdated: 'winrm.finding.other_av_outdated'
    };
    const SCAN_KEYS = { running: 'winrm.scan.running', done: 'winrm.scan.done', failed: 'winrm.scan.failed' };
    const COLUMNS = ['winrm.col.pc', 'winrm.col.protection', 'winrm.col.defender', 'winrm.col.findings', 'winrm.col.checked', 'winrm.col.scan', 'winrm.col.actions'];
    const INTERVALS = [15, 30, 60, 240, 1440];

    const state = { slot: null, data: null, status: 'loading', busy: new Set(), poll: null };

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

    function errorText(code) {
        return ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t('winrm.error.unknown');
    }

    function renderSettings(s) {
        const env = s.env_enabled ? '' : `<p class="endpoint-warning" role="alert">${esc(t('winrm.settings.env_off'))}</p>`;
        if (!isAdmin()) return `${env}<p class="endpoint-muted">🔒 ${esc(t('winrm.settings.admin_only'))}</p>`;
        const options = INTERVALS.map(m => `<option value="${m}" ${Number(s.interval_minutes) === m ? 'selected' : ''}>${esc(t('winrm.settings.every', { minutes: m }))}</option>`).join('');
        return `${env}<div class="endpoint-enrol">
                <label class="endpoint-toggle"><input type="checkbox" id="winrm-enabled" ${s.enabled ? 'checked' : ''}> ${esc(t('winrm.settings.enabled'))}</label>
                <label>${esc(t('winrm.settings.interval'))} <select id="winrm-interval">${options}</select></label>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.winrm.saveSettings">${esc(t('winrm.settings.save'))}</button>
            </div>
            <div class="endpoint-actions">
                <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmPrepare.open">${esc(t('winrm.prepare.button'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmForm.open">${esc(t('winrm.add'))}</button>
            </div>`;
    }

    function protectionCell(h) {
        const s = h.status;
        if (!s) return `<td>—</td>`;
        if (s.protection === 'defender') return `<td>${esc(t('winrm.protection.defender'))}</td>`;
        if (s.protection === 'other') {
            return `<td>${esc(t('winrm.protection.other', { name: s.protected_by || '?' }))}<br><small>${esc(t('winrm.protection.other_note'))}</small></td>`;
        }
        return `<td class="endpoint-bad">${esc(t('winrm.protection.none'))}</td>`;
    }

    function defenderCell(h) {
        const d = h.status && h.status.defender;
        if (!d) return `<td>${esc(t('winrm.defender.unavailable'))}</td>`;
        const rt = d.realtime_enabled ? t('winrm.defender.rt_on') : t('winrm.defender.rt_off');
        const age = d.signature_age_days == null ? '?' : Number(d.signature_age_days);
        return `<td>${esc(d.running_mode || '—')} · ${esc(rt)}<br><small>${esc(t('winrm.defender.signatures', { days: age, version: d.signature_version || '—' }))}</small></td>`;
    }

    function findingsCell(h) {
        const list = (h.findings || []).filter(f => FINDING_KEYS[f]);
        if (h.last_ok !== true) return `<td>—</td>`;
        if (!list.length) return `<td>${esc(t('winrm.finding.none'))}</td>`;
        return `<td class="endpoint-bad">${list.map(f => esc(t(FINDING_KEYS[f]))).join('<br>')}</td>`;
    }

    function checkedCell(h) {
        if (h.last_ok === null || h.last_ok === undefined) return `<td>${esc(t('winrm.never_checked'))}</td>`;
        if (h.last_ok) return `<td>${esc(when(h.last_checked_at))}</td>`;
        const trust = isAdmin() && h.presented_sha256
            ? `<br><small>${esc(t('winrm.cert.presented'))} <code>${esc(h.presented_sha256)}</code></small>
               <br><button type="button" class="btn" data-on-click="Omnia.endpoint.winrm.trust" data-args="${args([h.id])}">${esc(t('winrm.cert.trust'))}</button>`
            : '';
        const stale = h.status_at ? `<br><small>${esc(t('winrm.last_good', { when: when(h.status_at) }))}</small>` : '';
        return `<td class="endpoint-bad" role="alert">${esc(when(h.last_checked_at))}<br>${esc(errorText(h.last_error))}${trust}${stale}</td>`;
    }

    function scanCell(h) {
        if (!h.scan_state) return `<td>—</td>`;
        const text = SCAN_KEYS[h.scan_state] ? t(SCAN_KEYS[h.scan_state]) : '—';
        const error = h.scan_state === 'failed' ? `<br><small>${esc(errorText(h.scan_error))}</small>` : '';
        return `<td>${esc(text)} (${esc(h.scan_type)})<br><small>${esc(when(h.scan_finished_at || h.scan_started_at))}</small>${error}</td>`;
    }

    function actionsCell(h) {
        if (!isAdmin()) return '<td></td>';
        const busy = state.busy.has(h.id) || h.scan_state === 'running' ? 'disabled' : '';
        const a = args([h.id]);
        return `<td class="endpoint-actions">
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.winrm.check" data-args="${a}">${esc(t('winrm.action.check'))}</button>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.winrm.scan" data-args="${args([h.id, 'quick'])}">${esc(t('winrm.action.quick_scan'))}</button>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.endpoint.winrm.scan" data-args="${args([h.id, 'full'])}">${esc(t('winrm.action.full_scan'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.endpoint.winrm.edit" data-args="${a}">${esc(t('winrm.action.edit'))}</button>
            <button type="button" class="btn btn-danger" data-on-click="Omnia.endpoint.winrm.remove" data-args="${a}">${esc(t('winrm.action.remove'))}</button>
        </td>`;
    }

    function detectionsRow(h) {
        const list = h.detections || [];
        const note = h.status && h.status.protection === 'other' ? `<p class="endpoint-muted">${esc(t('winrm.detections.third_party_note'))}</p>` : '';
        if (!list.length) return note ? `<tr><td colspan="${COLUMNS.length}">${note}</td></tr>` : '';
        const items = list.map(d => `<li class="${d.unresolved ? 'endpoint-bad' : ''}">${esc(when(d.detected_at || d.first_seen))} — ${esc(d.name || d.threat_id)}
            ${(d.resources || []).map(r => `<br><small class="endpoint-path">${esc(r)}</small>`).join('')}
            ${d.unresolved ? `<br><strong>${esc(t('winrm.detections.unresolved'))}</strong>` : ''}</li>`).join('');
        return `<tr><td colspan="${COLUMNS.length}"><details><summary>${esc(t('winrm.detections.title', { n: list.length }))}</summary>${note}<ul>${items}</ul></details></td></tr>`;
    }

    function renderHosts(list) {
        if (!list.length) return `<p class="endpoint-muted">${esc(t('winrm.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = list.map(h => `<tr class="${h.enabled ? '' : 'endpoint-dim'}">
                <td>${esc(h.name)}<br><small>${esc(h.host)}:${esc(h.port)} · ${esc(h.username)}${h.cert_sha256 ? ' · 📌' : ''}</small></td>
                ${protectionCell(h)}${defenderCell(h)}${findingsCell(h)}${checkedCell(h)}${scanCell(h)}${actionsCell(h)}
            </tr>${detectionsRow(h)}`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        let body;
        if (state.status === 'loading') body = `<p>${esc(t('loading'))}</p>`;
        else if (state.status === 'forbidden') body = `<p class="endpoint-muted">🔒 ${esc(t('endpoint.admin_only_view'))}</p>`;
        else if (state.status !== 'ok' || !state.data) body = `<p class="endpoint-bad" role="alert">${esc(t('endpoint.load_error'))}</p>`;
        else body = `${renderSettings(state.data.settings || {})}${renderHosts(state.data.hosts || [])}`;
        state.slot.innerHTML = `
            <section class="glass-panel endpoint-section">
                <div class="endpoint-section-head">
                    <h3>🪟 ${esc(t('winrm.heading'))}</h3>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.winrm.load">${esc(t('endpoint.refresh'))}</button>
                </div>
                <div class="winrm-choice" role="note">
                    <strong>${esc(t('winrm.choice.title'))}</strong>
                    <ul>
                        <li>${esc(t('winrm.choice.agent'))}</li>
                        <li>${esc(t('winrm.choice.winrm'))}</li>
                    </ul>
                </div>
                <p class="endpoint-muted">${esc(t('winrm.intro'))}</p>
                <div id="winrm-prepare-slot"></div>
                <div id="winrm-form-slot"></div>
                <div aria-live="polite">${body}</div>
            </section>`;
        if (Omnia.endpoint.winrmPrepare) Omnia.endpoint.winrmPrepare.redraw();
    }

    async function load() {
        const res = await Omnia.api.get(BASE + 'hosts', { withStatus: true }).catch(() => null);
        state.status = res && res.ok ? 'ok' : res && res.status === 403 ? 'forbidden' : 'error';
        state.data = res && res.ok ? res.data : null;
        render();
        // the tab counter of the Endpoint page (session 4m)
        if (Omnia.endpoint && Omnia.endpoint.page && typeof Omnia.endpoint.page.changed === 'function') Omnia.endpoint.page.changed();
        // a running scan ends on its own: look again in a while
        const running = state.data && (state.data.hosts || []).some(h => h.scan_state === 'running');
        clearTimeout(state.poll);
        if (running && state.slot && document.body.contains(state.slot)) state.poll = setTimeout(load, 30000);
    }

    function hostById(id) {
        return ((state.data && state.data.hosts) || []).find(h => h.id === Number(id));
    }

    async function act(id, task, failKey) {
        if (!isAdmin() || state.busy.has(id)) return;
        state.busy.add(id);
        render();
        try {
            await task();
        } catch (e) {
            console.debug('WinRM: request failed', e);
            if (!e || e.status !== 403) toast(e && ERROR_KEYS[e.detail] ? t(ERROR_KEYS[e.detail]) : t(failKey), 'error');
        }
        state.busy.delete(id);
        await load();
    }

    function check(id) {
        return act(id, async () => {
            const r = await Omnia.api.post(`${BASE}hosts/${Number(id)}/check`, {});
            if (r && r.ok) toast(t('winrm.checked_ok'), 'success');
            else toast(errorText(r && r.error), 'error');
        }, 'winrm.action_error');
    }

    function scan(id, kind) {
        return act(id, async () => {
            await Omnia.api.post(`${BASE}hosts/${Number(id)}/scan`, { type: kind === 'full' ? 'full' : 'quick' });
            toast(t('winrm.scan.started'), 'success');
        }, 'winrm.action_error');
    }

    function trust(id) {
        const h = hostById(id);
        if (!h || !h.presented_sha256) return;
        const body = { name: h.name, host: h.host, port: h.port, username: h.username, enabled: !!h.enabled, cert_sha256: h.presented_sha256 };
        return act(id, async () => {
            await Omnia.api.put(`${BASE}hosts/${Number(id)}`, body);
            toast(t('winrm.cert.trusted'), 'success');
        }, 'winrm.action_error');
    }

    async function remove(id) {
        if (!(await window.showConfirmDialog({ message: t('winrm.remove_confirm'), variant: 'danger' }))) return;
        return act(id, () => Omnia.api.delete(`${BASE}hosts/${Number(id)}`), 'winrm.action_error');
    }

    function edit(id) {
        if (Omnia.endpoint.winrmForm) Omnia.endpoint.winrmForm.open(hostById(id));
    }

    async function saveSettings() {
        if (!isAdmin() || !state.slot) return;
        const enabled = state.slot.querySelector('#winrm-enabled');
        const interval = state.slot.querySelector('#winrm-interval');
        try {
            await Omnia.api.put(BASE + 'settings', { enabled: !!(enabled && enabled.checked), interval_minutes: Number(interval && interval.value) });
            toast(t('winrm.settings.saved'), 'success');
        } catch (e) {
            console.debug('WinRM: settings not saved', e);
            if (!e || e.status !== 403) toast(t('winrm.settings.save_error'), 'error');
        }
        await load();
    }

    function mount(slot) {
        state.slot = slot;
        state.status = 'loading';
        // a new visit of the page starts with "Prepare a PC" closed
        if (Omnia.endpoint.winrmPrepare) Omnia.endpoint.winrmPrepare.state.open = false;
        render();
        load();
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.winrm = { mount, load, check, scan, trust, remove, edit, saveSettings, state, formSlot: () => state.slot && state.slot.querySelector('#winrm-form-slot'),
        prepareSlot: () => state.slot && state.slot.querySelector('#winrm-prepare-slot') };
})(window);
