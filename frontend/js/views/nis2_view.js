// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2: view "NIS2 incidents" (route "incidenti-nis2"). The incident list with the countdown of
// each report stage (early warning, incident notification, final report) from the country profile,
// one incident with its stages, history and "mark as sent", the wizard (views/nis2_wizard.js) and
// the drafts (views/nis2_draft.js). Omnia never sends anything to an authority: a person submits
// each report through the authority's channel and presses "sent" here.
// API (Admin only): /api/nis2/incidents*, /api/nis2/countries (crate::nis2), /api/nis2/drafts/* .
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STAGES = ['early_warning', 'notification', 'final_report'];
    const EVENTS = ['created', 'confirmed', 'updated', 'stage_sent', 'stage_unmarked', 'closed', 'reopened', 'reminder'];
    const SOON_SECS = 6 * 3600;
    const TICK_MS = 30000;
    const state = { root: null, list: null, error: false, incident: null, mode: 'list', timer: null, sending: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString(window.currentLang || undefined);
    }

    function duration(secs) {
        const s = Math.abs(Math.trunc(secs));
        const d = Math.floor(s / 86400);
        const h = Math.floor((s % 86400) / 3600);
        const m = Math.floor((s % 3600) / 60);
        return d > 0 ? t('nis2.duration.dh', { d, h }) : t('nis2.duration.hm', { h, m });
    }

    // the history note written by the server (nis2/store.rs: "country=IT severity=high", "stage=x sent_at=n
    // reference=...", "title threats") in words; a part it does not know stays as it is
    const NOTE_FIELDS = { title: 'nis2.wizard.title', description: 'nis2.wizard.description', threats: 'nis2.wizard.threats' };
    function noteText(note) {
        const text = String(note || '');
        const ref = text.indexOf('reference=');
        const beforeRef = ref >= 0 ? text.slice(0, ref) : text;
        const parts = beforeRef.split(' ').filter(Boolean).map(part => {
            const eq = part.indexOf('=');
            if (eq < 0) return NOTE_FIELDS[part] ? t(NOTE_FIELDS[part]) : part;
            const key = part.slice(0, eq);
            const value = part.slice(eq + 1);
            if (key === 'country') return `${t('nis2.wizard.country')}: ${value}`;
            if (key === 'severity') return `${t('nis2.wizard.severity')}: ${window.tOpt('nis2.severity.' + value) || value}`;
            if (key === 'stage') return window.tOpt('nis2.stage.' + value) || value;
            if (key === 'confirmed_at') return `${t('nis2.wizard.confirmed')}: ${value === 'none' ? '—' : when(value)}`;
            if (key === 'detected_at') return `${t('nis2.wizard.detected')}: ${when(value)}`;
            if (key === 'sent_at') return `${t('nis2.sent.at')}: ${when(value)}`;
            if (key === 'kind') return window.tOpt('nis2.state.' + (value === 'soon' ? 'pending' : value)) || value;
            return part;
        });
        const reference = ref >= 0 ? text.slice(ref + 'reference='.length).trim() : '';
        if (reference) parts.push(t('nis2.draft.reference', { ref: reference }));
        return parts.join(', ');
    }

    // the stage's countdown, from due_at and the browser clock (refreshed every TICK_MS)
    function countdown(s) {
        if (s.sent_at) {
            const late = s.state === 'sent_late';
            return `<span class="nis2-countdown ${late ? 'nis2-countdown-late' : 'nis2-countdown-sent'}">${esc(t(late ? 'nis2.countdown.sent_late' : 'nis2.countdown.sent'))}</span>`;
        }
        if (!s.due_at) return `<span class="nis2-countdown nis2-countdown-soon">${esc(t('nis2.countdown.waiting'))}</span>`;
        const left = Number(s.due_at) - Date.now() / 1000;
        if (left < 0) return `<span class="nis2-countdown nis2-countdown-late">${esc(t('nis2.countdown.overdue', { time: duration(left) }))}</span>`;
        const cls = left < SOON_SECS ? 'nis2-countdown-soon' : 'nis2-countdown-ok';
        return `<span class="nis2-countdown ${cls}">${esc(t('nis2.countdown.left', { time: duration(left) }))}</span>`;
    }

    function stageOf(incident, id) {
        return (incident.deadlines || []).find(s => s.stage === id) || { stage: id };
    }

    // the stage that needs attention first: the earliest due stage not sent
    function nextStage(incident) {
        const open = (incident.deadlines || []).filter(s => !s.sent_at);
        if (!open.length) return null;
        return open.slice().sort((a, b) => (Number(a.due_at) || Infinity) - (Number(b.due_at) || Infinity))[0];
    }

    function renderList() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('nis2.load_error'))}</p>`;
        if (!state.list) return `<p>${esc(t('loading'))}</p>`;
        if (!state.list.length) return `<p class="vuln-muted">${esc(t('nis2.empty'))}</p>`;
        const head = ['nis2.col.incident', 'nis2.col.country', 'nis2.col.severity', 'nis2.col.status', 'nis2.col.next', 'nis2.col.countdown']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.list.map(i => {
            const next = nextStage(i);
            return `<tr>
                <td><button type="button" class="btn" data-on-click="Omnia.nis2.view.openIncident" data-args="${esc(JSON.stringify([i.id]))}">#${esc(i.id)} ${esc(i.title)}</button></td>
                <td>${esc(i.country)}</td>
                <td>${esc(t('nis2.severity.' + i.severity))}</td>
                <td>${esc(t('nis2.status.' + (i.status === 'closed' ? 'closed' : 'open')))}</td>
                <td>${next ? esc(t('nis2.stage.' + next.stage)) : esc(t('nis2.all_sent'))}</td>
                <td>${next ? countdown(next) : ''}</td>
            </tr>`;
        }).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function safeUrl(url) {
        return /^https:\/\/[^\s"'<>]+$/.test(String(url || '')) ? url : '';
    }

    function sendForm(s) {
        const id = `nis2-sent-${esc(s.stage)}`;
        return `<div class="nis2-form">
            <label>${esc(t('nis2.sent.at'))}<input id="${id}-at" type="datetime-local"></label>
            <label>${esc(t('nis2.sent.reference'))}<input id="${id}-ref" type="text" maxlength="120" autocomplete="off"></label>
        </div>
        <p class="vuln-muted">${esc(t('nis2.sent.help'))}</p>
        <div class="nis2-actions">
            <button type="button" class="btn" data-on-click="Omnia.nis2.view.cancelSent">${esc(t('nis2.wizard.cancel'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.nis2.view.confirmSent" data-args="${esc(JSON.stringify([s.stage]))}">${esc(t('nis2.sent.confirm'))}</button>
        </div>`;
    }

    function stageCard(incident, id) {
        const s = stageOf(incident, id);
        const args = esc(JSON.stringify([id]));
        const due = s.due_at ? t('nis2.due', { date: when(s.due_at) }) + (s.provisional ? ' ' + t('nis2.provisional') : '') : t('nis2.no_due');
        // the law's own name of the stage, only when it says something the title does not
        const showLocalName = s.local_name && s.local_name.trim().toLowerCase() !== t('nis2.stage.' + id).trim().toLowerCase();
        const sent = s.sent_at ? t('nis2.draft.sent_on', { date: when(s.sent_at) }) + (s.reference ? ' — ' + t('nis2.draft.reference', { ref: s.reference }) : '') : '';
        const actions = state.sending === id ? sendForm(s) : `<div class="nis2-actions">
                <button type="button" class="btn" data-on-click="Omnia.nis2.view.openDraft" data-args="${args}">${esc(t('nis2.open_draft'))}</button>
                ${s.sent_at
                    ? `<button type="button" class="btn" data-on-click="Omnia.nis2.view.clearSent" data-args="${args}">${esc(t('nis2.sent.clear'))}</button>`
                    : `<button type="button" class="btn" data-on-click="Omnia.nis2.view.startSent" data-args="${args}">${esc(t('nis2.sent.mark'))}</button>`}
            </div>`;
        return `<div class="nis2-stage">
            <h4>${esc(t('nis2.stage.' + id))}${showLocalName ? ` <span class="vuln-muted">(${esc(s.local_name)})</span>` : ''}</h4>
            <p>${countdown(s)}${s.state === 'pending' ? ` <span class="vuln-muted">${esc(t('nis2.state.' + s.state))}</span>` : ''}</p>
            <p>${esc(due)}</p>
            ${sent ? `<p class="compliance-ok">${esc(sent)}</p>` : ''}
            ${s.law_ref ? `<p class="vuln-muted">${esc(s.law_ref)}</p>` : ''}
            ${s.verified === false ? `<p class="compliance-missing">${esc(t('nis2.unverified'))}</p>` : ''}
            ${actions}
        </div>`;
    }

    function renderIncident() {
        const i = state.incident;
        if (!i) return `<p>${esc(t('loading'))}</p>`;
        const authority = i.authority || {};
        const portal = safeUrl(authority.portal_url);
        const events = (i.events || []).map(e => `<li>${esc(when(e.at))} — ${esc(e.username)} — ${esc(EVENTS.includes(e.action) ? t('nis2.event.' + e.action) : e.action)}${e.note ? ' — ' + esc(noteText(e.note)) : ''}</li>`).join('');
        const closed = i.status === 'closed';
        return `<section class="settings-card">
            <button type="button" class="btn" data-on-click="Omnia.nis2.view.backToList">← ${esc(t('nis2.back'))}</button>
            <h3>#${esc(i.id)} ${esc(i.title)}</h3>
            <p>${esc(t('nis2.severity.' + i.severity))} — ${esc(t('nis2.status.' + (closed ? 'closed' : 'open')))} — ${esc(i.country)}</p>
            <p><strong>${esc(authority.name || '')}</strong>${portal ? ` — <a href="${esc(portal)}" target="_blank" rel="noopener noreferrer">${esc(t('nis2.portal'))}</a>` : ''}
               ${authority.verified === false ? `<span class="compliance-missing">${esc(t('nis2.unverified'))}</span>` : ''}</p>
            ${i.profile_found === false ? `<p class="compliance-missing">${esc(t('nis2.no_profile'))}</p>` : ''}
            <p>${esc(t('nis2.wizard.detected'))}: ${esc(when(i.detected_at))} — ${esc(t('nis2.wizard.confirmed'))}: ${i.confirmed_at ? esc(when(i.confirmed_at)) : `<span class="compliance-missing">${esc(t('nis2.wizard.not_confirmed'))}</span>`}</p>
            ${i.description ? `<pre class="compliance-plan-read">${esc(i.description)}</pre>` : ''}
            <div class="nis2-actions">
                <button type="button" class="btn" data-on-click="Omnia.nis2.view.edit">${esc(t('nis2.edit'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.nis2.view.toggleOpen">${esc(t(closed ? 'nis2.reopen' : 'nis2.close'))}</button>
            </div>
            <div class="nis2-stages">${STAGES.map(id => stageCard(i, id)).join('')}</div>
            <h4>${esc(t('nis2.history'))}</h4>
            ${events ? `<ul>${events}</ul>` : `<p class="vuln-muted">${esc(t('nis2.draft.none'))}</p>`}
        </section>`;
    }

    // the incidents are Admin only (access_control: /api/nis2/): other roles see why, not a button that fails
    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function render() {
        if (!state.root) return;
        if (state.mode === 'wizard' || state.mode === 'draft') return;
        const body = !isAdmin() ? `<p class="vuln-muted">🔒 ${esc(t('nis2.admin_only'))}</p>` : state.mode === 'incident' ? renderIncident() : `
            <div class="nis2-actions"><button type="button" class="btn btn-primary" data-on-click="Omnia.nis2.view.create">+ ${esc(t('nis2.new'))}</button></div>
            ${renderList()}`;
        state.root.innerHTML = `
            <div class="vuln-view nis2-view">
                <div class="vuln-header">
                    <h2>🚨 ${esc(t('nis2.title'))}</h2>
                    <p class="vuln-muted">${esc(t('nis2.subtitle'))}</p>
                </div>
                <p class="vuln-banner vuln-banner-info" role="note">${esc(t('nis2.notice'))}</p>
                ${body}
            </div>`;
    }

    function slot() {
        state.root.innerHTML = '<div class="vuln-view nis2-view"><div id="nis2-slot"></div></div>';
        return state.root.querySelector('#nis2-slot');
    }

    async function loadList() {
        try {
            const data = await Omnia.api.get('/api/nis2/incidents');
            state.list = (data && Array.isArray(data.incidents)) ? data.incidents : [];
            state.error = false;
        } catch (e) {
            console.debug('NIS2 incidents not loaded', e);
            state.error = true;
        }
    }

    async function loadIncident(id) {
        try {
            state.incident = await Omnia.api.get(`/api/nis2/incidents/${encodeURIComponent(id)}`);
        } catch (e) {
            console.debug('NIS2 incident not loaded', e);
            toast(t('nis2.load_error'), 'error');
            state.incident = null;
            state.mode = 'list';
        }
    }

    async function backToList() {
        state.mode = 'list';
        state.incident = null;
        state.sending = null;
        render();
        await loadList();
        render();
    }

    async function openIncident(id) {
        state.mode = 'incident';
        state.sending = null;
        state.incident = null;
        render();
        await loadIncident(id);
        render();
    }

    function create() {
        state.mode = 'wizard';
        Omnia.nis2.wizard.open(slot(), null, saved => (saved && saved.id ? openIncident(saved.id) : backToList()));
    }

    function edit() {
        if (!state.incident) return;
        const current = state.incident;
        state.mode = 'wizard';
        Omnia.nis2.wizard.open(slot(), current, () => openIncident(current.id));
    }

    function openDraft(stage) {
        if (!state.incident) return;
        const id = state.incident.id;
        state.mode = 'draft';
        Omnia.nis2.draft.open(slot(), id, stage, () => openIncident(id));
    }

    function startSent(stage) {
        state.sending = stage;
        render();
        const at = state.root.querySelector(`#nis2-sent-${stage}-at`);
        if (at) {
            const d = new Date();
            const pad = v => String(v).padStart(2, '0');
            at.value = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
        }
    }

    function cancelSent() {
        state.sending = null;
        render();
    }

    async function postSent(stage, body) {
        const id = state.incident.id;
        try {
            await Omnia.api.post(`/api/nis2/incidents/${encodeURIComponent(id)}/stages/${encodeURIComponent(stage)}/sent`, body);
            toast(t('nis2.sent.saved'), 'success');
        } catch (e) {
            console.debug('NIS2 stage not marked', e);
            const code = e && e.code;
            const key = code === 'bad_time' ? 'nis2.wizard.bad_time' : (['bad_reference', 'bad_stage', 'not_found'].includes(code) ? 'nis2.error.' + code : 'nis2.sent.error');
            if (!e || e.status !== 403) toast(t(key), 'error');
            return;
        }
        await openIncident(id);
    }

    async function confirmSent(stage) {
        if (!state.incident || !STAGES.includes(stage)) return;
        const at = state.root.querySelector(`#nis2-sent-${stage}-at`);
        const ref = state.root.querySelector(`#nis2-sent-${stage}-ref`);
        const ms = at && at.value ? new Date(at.value).getTime() : NaN;
        const body = { reference: ref ? ref.value.trim() : '' };
        if (Number.isFinite(ms)) body.sent_at = Math.floor(ms / 1000);
        await postSent(stage, body);
    }

    async function clearSent(stage) {
        if (!state.incident || !STAGES.includes(stage)) return;
        const ok = typeof window.showConfirmDialog === 'function' ? await window.showConfirmDialog({ message: t('nis2.sent.clear_confirm') }) : false;
        if (ok) await postSent(stage, { sent: false });
    }

    async function toggleOpen() {
        if (!state.incident) return;
        const id = state.incident.id;
        const action = state.incident.status === 'closed' ? 'reopen' : 'close';
        try {
            await Omnia.api.post(`/api/nis2/incidents/${encodeURIComponent(id)}/${action}`, {});
        } catch (e) {
            console.debug('NIS2 incident not changed', e);
            if (!e || e.status !== 403) toast(t('nis2.sent.error'), 'error');
            return;
        }
        await openIncident(id);
    }

    // refreshes the countdowns while the view is on screen; stops once it is gone
    function tick() {
        if (!state.root || !document.body.contains(state.root) || !state.root.querySelector('.nis2-view')) {
            clearInterval(state.timer);
            state.timer = null;
            return;
        }
        if (state.sending === null && (state.mode === 'list' || state.mode === 'incident')) render();
    }

    async function renderNis2View(container) {
        state.root = container;
        state.mode = 'list';
        state.list = null;
        state.incident = null;
        state.sending = null;
        state.error = false;
        render();
        if (!isAdmin()) return;
        if (!state.timer) state.timer = setInterval(tick, TICK_MS);
        await loadList();
        render();
    }

    window.Omnia = window.Omnia || {};
    Omnia.nis2 = Omnia.nis2 || {};
    Omnia.nis2.view = { openIncident, backToList, create, edit, openDraft, startSent, cancelSent, confirmSent, clearSent, toggleOpen };
    window.renderNis2View = renderNis2View;
})(window);
