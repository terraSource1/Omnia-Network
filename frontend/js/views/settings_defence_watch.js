// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Difesa Reale: Settings → "Normalità della rete" card (watching the watcher).
// GET /api/anomaly/baseline (everyone): state learning | proposed | approved, the proposed and approved
// values, the live values, the last drift and when the external heartbeat was last called.
// POST /api/anomaly/baseline/approve and /relearn are Admin only (the server enforces it too).
// Device labels come from scans: every server value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/anomaly/baseline';
    const METRICS = ['latency_ms', 'jitter_ms', 'packet_loss'];
    const SHOWN_DEVICES = 10;
    // a heartbeat older than this means no external probe is watching
    const HEARTBEAT_STALE_MS = 5 * 60 * 1000;

    const state = { data: null, status: 'loading', busy: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function when(iso) {
        if (!iso) return '—';
        const d = new Date(iso);
        return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
    }

    function num(value) {
        const n = Number(value);
        return Number.isFinite(n) ? n.toFixed(1) : '—';
    }

    function metricsTable(metrics, live) {
        if (!metrics) return '';
        const rows = METRICS.map(m => `
            <tr>
                <th scope="row">${esc(t('defence_watch.metric.' + m))}</th>
                <td>${esc(num(metrics[m]))}</td>
                ${live !== undefined ? `<td>${live ? esc(num(live[m])) : '—'}</td>` : ''}
            </tr>`).join('');
        const head = live !== undefined
            ? `<tr><th></th><th scope="col">${esc(t('defence_watch.col_approved'))}</th><th scope="col">${esc(t('defence_watch.col_live'))}</th></tr>`
            : '';
        return `<table class="defence-watch-table">${head}${rows}</table>`;
    }

    function deviceList(profile) {
        const devices = Array.isArray(profile.devices) ? profile.devices.slice(0, SHOWN_DEVICES) : [];
        if (!devices.length) return '';
        const items = devices.map(d => `<li><span>${esc(d.device)}</span> <strong>${esc(num(d.latency_ms))} ms</strong> ± ${esc(num(d.latency_sd))}</li>`).join('');
        const total = Number(profile.devices_total) || devices.length;
        const more = total > devices.length ? `<li class="defence-watch-muted">${esc(t('defence_watch.more_devices', { count: total - devices.length }))}</li>` : '';
        return `<ul class="defence-watch-devices">${items}${more}</ul>`;
    }

    function profileSummary(profile) {
        const m = profile.metrics || {};
        return `<p class="defence-watch-muted">${esc(t('defence_watch.learned_period', {
            from: when(profile.learned_from), to: when(profile.learned_to),
            samples: Number(m.samples) || 0, devices: Number(m.devices) || 0
        }))}</p>`;
    }

    function renderLearning(d) {
        const l = d.learning || {};
        if (!l.active) return '';
        const ready = l.ready_at ? t('defence_watch.ready_at', { when: when(l.ready_at) }) : t('defence_watch.waiting_first');
        return `<p>${esc(t('defence_watch.learning_progress', { samples: Number(l.samples) || 0, min: Number(l.min_samples) || 0, devices: Number(l.devices) || 0 }))} — ${esc(ready)}</p>`;
    }

    function renderProposed(d) {
        if (!d.proposed) return '';
        return `
            <section class="defence-watch-block">
                <h4>${esc(t('defence_watch.proposed_title'))}</h4>
                <p>${esc(t('defence_watch.proposed_help'))}</p>
                ${profileSummary(d.proposed)}
                ${metricsTable(d.proposed.metrics)}
                ${deviceList(d.proposed)}
            </section>`;
    }

    function renderApproved(d) {
        if (!d.approved) return '';
        return `
            <section class="defence-watch-block">
                <h4>${esc(t('defence_watch.approved_title'))}</h4>
                <p class="defence-watch-muted">${esc(t('defence_watch.approved_by', { user: d.approved.approved_by, when: when(d.approved.approved_at) }))}</p>
                ${metricsTable(d.approved.metrics, d.live || null)}
                ${d.live ? '' : `<p class="defence-watch-muted">${esc(t('defence_watch.live_waiting'))}</p>`}
                ${deviceList(d.approved)}
            </section>`;
    }

    function renderDrift(d) {
        const drift = d.drift;
        if (!drift || !Array.isArray(drift.items) || !drift.items.length) return '';
        const items = drift.items.map(i => `<li>${esc(t('defence_watch.metric.' + i.metric))}: ${esc(num(i.approved))} → ${esc(num(i.live))}${i.change_pct !== null && i.change_pct !== undefined ? ` (${esc(num(i.change_pct))} %)` : ''}</li>`).join('');
        return `
            <div class="defence-watch-drift" role="alert">
                <strong>⚠️ ${esc(t('defence_watch.drift_title', { when: when(drift.detected_at) }))}</strong>
                <p>${esc(t('defence_watch.drift_help'))}</p>
                <ul>${items}</ul>
            </div>`;
    }

    function renderHeartbeat(d) {
        const last = d.heartbeat && d.heartbeat.last_seen;
        const fresh = last && Date.now() - new Date(last).getTime() < HEARTBEAT_STALE_MS;
        const text = !last ? t('defence_watch.heartbeat_never')
            : fresh ? t('defence_watch.heartbeat_ok', { when: when(last) })
                : t('defence_watch.heartbeat_stale', { when: when(last) });
        return `<p class="defence-watch-heartbeat ${fresh ? 'is-ok' : 'is-warn'}">🛰️ ${esc(text)}</p>`;
    }

    function renderButtons(d) {
        if (!isAdmin()) return `<p class="defence-watch-muted">🔒 ${esc(t('defence_watch.admin_only'))}</p>`;
        const busy = state.busy ? 'disabled' : '';
        const approve = d.state === 'proposed'
            ? `<button type="button" class="btn btn-primary" ${busy} data-on-click="OmniaDefenceWatch.approve">${esc(t('defence_watch.approve'))}</button>`
            : '';
        return `<div class="defence-watch-actions">${approve}
            <button type="button" class="btn" ${busy} data-on-click="OmniaDefenceWatch.relearn">${esc(t('defence_watch.relearn'))}</button></div>`;
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status === 'unavailable') return `<p>${esc(t('defence_watch.unavailable'))}</p>`;
        if (state.status === 'error' || !state.data) return `<p>${esc(t('defence_watch.load_error'))}</p>`;
        const d = state.data;
        const known = ['learning', 'proposed', 'approved'].includes(d.state) ? d.state : 'learning';
        return `
            <p class="defence-watch-state defence-watch-state-${esc(known)}"><strong>${esc(t('defence_watch.state.' + known))}</strong> — ${esc(t('defence_watch.state_help.' + known))}</p>
            ${renderDrift(d)}
            ${renderLearning(d)}
            ${renderProposed(d)}
            ${renderApproved(d)}
            ${renderHeartbeat(d)}
            ${renderButtons(d)}`;
    }

    function render() {
        const slot = document.getElementById('defence-watch-body');
        if (slot) slot.innerHTML = renderBody();
    }

    function renderCard() {
        return `
            <div class="settings-card" id="defence-watch-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>🧪</span> ${esc(t('defence_watch.card_title'))}</h3>
                        <p>${esc(t('defence_watch.card_desc'))}</p>
                    </div>
                </div>
                <div id="defence-watch-body" aria-live="polite"></div>
            </div>`;
    }

    async function load() {
        if (!document.getElementById('defence-watch-card')) return;
        state.status = 'loading';
        render();
        try {
            const res = await Omnia.api.get(ENDPOINT, { withStatus: true });
            if (res.status === 404) {
                state.status = 'unavailable';
            } else if (!res.ok) {
                throw new Error('HTTP ' + res.status);
            } else {
                state.data = res.data;
                state.status = 'ok';
            }
        } catch (e) {
            console.debug('Network baseline: loading failed', e);
            state.status = 'error';
        }
        render();
    }

    async function post(action, okKey) {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        render();
        try {
            const res = await Omnia.api.post(`${ENDPOINT}/${action}`, undefined, { withStatus: true });
            if (res.status === 409) {
                toast(t('defence_watch.nothing_to_approve'), 'error');
            } else if (res.ok) {
                state.data = res.data;
                toast(t(okKey), 'success');
            } else if (res.status !== 403) {
                // 403 is already explained by Omnia.api (api_client.js)
                throw new Error('HTTP ' + res.status);
            }
        } catch (e) {
            console.debug('Network baseline: action failed', e);
            toast(t('defence_watch.action_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function approve() {
        const ok = await window.showConfirmDialog({ message: t('defence_watch.approve_confirm'), confirmText: t('defence_watch.approve') });
        if (ok) await post('approve', 'defence_watch.approved_done');
    }

    async function relearn() {
        const ok = await window.showConfirmDialog({ message: t('defence_watch.relearn_confirm'), confirmText: t('defence_watch.relearn') });
        if (ok) await post('relearn', 'defence_watch.relearn_done');
    }

    Omnia.settings.renderDefenceWatchCard = renderCard;
    window.OmniaDefenceWatch = { load, approve, relearn, render };
})(window);
