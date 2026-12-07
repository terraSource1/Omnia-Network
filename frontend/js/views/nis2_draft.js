// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2: the draft of one report stage (early warning, incident notification, final report).
// GET /api/nis2/drafts/:id/:stage?lang= gives the fields art. 23(4) asks for, each with the text
// Omnia prefilled from its data (devices, threats, operations log) or the text a person saved;
// PUT saves the edits, DELETE goes back to the prefilled texts; .../pdf and .../text export it.
// Omnia never sends the draft: the company submits it through the authority's channel.
// Every text here may come from scanned devices: it is always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MAX_CHARS = 8000;
    const CHOICES = ['unknown', 'yes', 'no'];
    // the `contents` ids of the country profiles (backend/rules/nis2_countries/*.json)
    const CONTENTS = ['suspected_malicious', 'cross_border', 'update_early_warning', 'initial_assessment', 'severity_impact',
        'indicators_of_compromise', 'detailed_description', 'threat_or_root_cause', 'mitigation_measures', 'cross_border_impact'];
    const state = { slot: null, id: null, stage: null, draft: null, busy: false, error: false, text: null, onClose: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function lang() {
        return encodeURIComponent(window.currentLang || 'it');
    }

    function base() {
        return `/api/nis2/drafts/${encodeURIComponent(state.id)}/${encodeURIComponent(state.stage)}`;
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString(window.currentLang || undefined);
    }

    function fieldInput(f) {
        const id = `nis2-field-${esc(f.id)}`;
        const label = `<label for="${id}">${esc(t('nis2.field.' + f.id))} <span class="vuln-muted">(${esc(f.basis)})</span>${f.edited ? ` <span class="nis2-edited">${esc(t('nis2.draft.edited'))}</span>` : ''}</label>`;
        if (f.kind === 'choice') {
            const options = CHOICES.map(c => `<option value="${c}" ${f.value === c ? 'selected' : ''}>${esc(t('nis2.choice.' + c))}</option>`).join('');
            return `<div class="nis2-field">${label}<select id="${id}" data-field="${esc(f.id)}" ${state.busy ? 'disabled' : ''}>${options}</select></div>`;
        }
        return `<div class="nis2-field">${label}<textarea id="${id}" data-field="${esc(f.id)}" rows="5" maxlength="${MAX_CHARS}" spellcheck="true" ${state.busy ? 'disabled' : ''}>${esc(f.value)}</textarea></div>`;
    }

    function factList(titleKey, items) {
        const body = items.length ? `<ul>${items.map(i => `<li>${esc(i)}</li>`).join('')}</ul>` : `<p class="vuln-muted">${esc(t('nis2.draft.none'))}</p>`;
        return `<div class="nis2-facts"><h4>${esc(t(titleKey))} (${items.length})</h4>${body}</div>`;
    }

    function renderFacts(f) {
        const join = parts => parts.filter(Boolean).join(' — ');
        const devices = (f.devices || []).map(d => join([d.name, d.ip, d.mac, d.kind, d.department]));
        const threats = (f.threats || []).map(x => join([x.created_at, x.threat_type ? (window.tOpt('threat_title_' + String(x.threat_type).toLowerCase()) || x.threat_type) : '', `${x.source_ip || ''} ${x.source_mac || ''}`.trim(), x.details]));
        const actions = (f.actions || []).map(a => join([a.at, a.action, a.target, a.status, a.actor]));
        return factList('nis2.draft.devices', devices) + factList('nis2.draft.threats', threats) + factList('nis2.draft.actions', actions);
    }

    function stageStatus(s) {
        const parts = [];
        if (s.deadline_at) parts.push(t('nis2.draft.deadline', { date: when(s.deadline_at) }) + (s.unverified ? ' ' + t('nis2.unverified') : ''));
        parts.push(s.sent_at ? t('nis2.draft.sent_on', { date: when(s.sent_at) }) : t('nis2.draft.not_sent'));
        if (s.reference) parts.push(t('nis2.draft.reference', { ref: s.reference }));
        return parts.join(' — ');
    }

    function renderContents(s) {
        const ids = Array.isArray(s.contents) ? s.contents : [];
        if (!ids.length) return '';
        const items = ids.map(id => `<li>${esc(CONTENTS.includes(id) ? t('nis2.contents.' + id) : id)}</li>`).join('');
        return `<div class="nis2-facts"><h4>${esc(t('nis2.draft.asked'))}${s.law_ref ? ` <span class="vuln-muted">(${esc(s.law_ref)})</span>` : ''}</h4><ul>${items}</ul></div>`;
    }

    function renderText() {
        if (state.text === null) return '';
        return `<section class="settings-card nis2-text">
            <h4>${esc(t('nis2.draft.text_title'))}</h4>
            <p class="vuln-muted">${esc(t('nis2.draft.text_help'))}</p>
            <textarea id="nis2-draft-text" rows="14" readonly aria-label="${esc(t('nis2.draft.text_title'))}">${esc(state.text)}</textarea>
            <button type="button" class="btn" data-on-click="Omnia.nis2.draft.copyText">${esc(t('nis2.draft.copy'))}</button>
        </section>`;
    }

    function render() {
        if (!state.slot) return;
        if (state.error) {
            state.slot.innerHTML = `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('nis2.draft.load_error'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.nis2.draft.close">${esc(t('nis2.back'))}</button>`;
            return;
        }
        const d = state.draft;
        if (!d) {
            state.slot.innerHTML = `<p>${esc(t('loading'))}</p>`;
            return;
        }
        const pdf = `${base()}/pdf?lang=${lang()}`;
        const updated = d.updated_at ? t('nis2.draft.updated', { date: new Date(d.updated_at).toLocaleString(window.currentLang || undefined), user: d.updated_by || '—' }) : t('nis2.draft.prefilled');
        state.slot.innerHTML = `
            <section class="settings-card nis2-draft">
                <button type="button" class="btn" data-on-click="Omnia.nis2.draft.close">← ${esc(t('nis2.back'))}</button>
                <h3>${esc(t('nis2.stage.' + d.stage))} — #${esc(d.incident.id)} ${esc(d.incident.title)}</h3>
                <p class="vuln-banner vuln-banner-info" role="note">${esc(t('nis2.draft.notice'))}</p>
                <p><strong>${esc(d.incident.authority || '')}</strong> ${d.incident.country ? `(${esc(d.incident.country)})` : ''}</p>
                <p class="${d.stage_info.sent_at ? 'compliance-ok' : 'compliance-missing'}">${esc(stageStatus(d.stage_info))}</p>
                <p class="vuln-muted">${esc(updated)}</p>
                ${renderContents(d.stage_info)}
                <div class="nis2-fields">${d.fields.map(fieldInput).join('')}</div>
                <div class="nis2-actions">
                    <button type="button" class="btn btn-primary" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.nis2.draft.save">${esc(t('nis2.draft.save'))}</button>
                    <button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.nis2.draft.reset">${esc(t('nis2.draft.reset'))}</button>
                    <a class="btn" href="${esc(pdf)}" download="omnia_nis2_${esc(d.incident.id)}_${esc(d.stage)}.pdf">${esc(t('nis2.draft.pdf'))}</a>
                    <button type="button" class="btn" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.nis2.draft.showText">${esc(t('nis2.draft.text'))}</button>
                </div>
                ${renderText()}
                ${renderFacts(d.facts || {})}
            </section>`;
    }

    function collect() {
        const fields = {};
        if (!state.slot) return fields;
        state.slot.querySelectorAll('[data-field]').forEach(el => { fields[el.getAttribute('data-field')] = el.value; });
        return fields;
    }

    async function load() {
        state.error = false;
        state.text = null;
        try {
            state.draft = await Omnia.api.get(`${base()}?lang=${lang()}`);
        } catch (e) {
            console.debug('NIS2 draft not loaded', e);
            state.error = true;
        }
        render();
    }

    async function save() {
        if (state.busy || !state.draft) return;
        const fields = collect();
        if (Object.values(fields).some(v => String(v).length > MAX_CHARS)) {
            toast(t('nis2.draft.too_long'), 'error');
            return;
        }
        state.busy = true;
        render();
        try {
            state.draft = await Omnia.api.put(`${base()}?lang=${lang()}`, { fields });
            state.text = null;
            toast(t('nis2.draft.saved'), 'success');
        } catch (e) {
            console.debug('NIS2 draft not saved', e);
            if (!e || e.status !== 403) toast(t('nis2.draft.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function reset() {
        if (state.busy || !state.draft) return;
        const ok = typeof window.showConfirmDialog === 'function' ? await window.showConfirmDialog({ message: t('nis2.draft.reset_confirm') }) : false;
        if (!ok) return;
        state.busy = true;
        render();
        try {
            state.draft = await Omnia.api.delete(`${base()}?lang=${lang()}`);
            state.text = null;
        } catch (e) {
            console.debug('NIS2 draft not reset', e);
            if (!e || e.status !== 403) toast(t('nis2.draft.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function showText() {
        if (state.busy) return;
        try {
            const res = await Omnia.api.raw(`${base()}/text?lang=${lang()}`);
            if (!res.ok) throw new Error(String(res.status));
            state.text = await res.text();
        } catch (e) {
            console.debug('NIS2 draft text not loaded', e);
            toast(t('nis2.draft.load_error'), 'error');
            return;
        }
        render();
    }

    async function copyText() {
        const area = state.slot && state.slot.querySelector('#nis2-draft-text');
        if (!area) return;
        try {
            await navigator.clipboard.writeText(area.value);
            toast(t('nis2.draft.copied'), 'success');
        } catch (e) {
            area.select();
            toast(t('nis2.draft.copy_manual'), 'info');
        }
    }

    function close() {
        const back = state.onClose;
        state.draft = null;
        state.slot = null;
        if (typeof back === 'function') back();
    }

    async function open(slot, id, stage, onClose) {
        state.slot = slot;
        state.id = id;
        state.stage = stage;
        state.draft = null;
        state.onClose = onClose;
        render();
        await load();
    }

    window.Omnia = window.Omnia || {};
    Omnia.nis2 = Omnia.nis2 || {};
    Omnia.nis2.draft = { open, save, reset, showText, copyText, close };
})(window);
