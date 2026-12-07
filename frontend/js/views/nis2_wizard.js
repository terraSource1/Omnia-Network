// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia NIS2: the wizard that records or edits an incident, in four steps: what happened
// (title, description, severity, country profile), when (detected, confirmed as significant:
// the countdown starts there), which threats Omnia saw (linked threats prefill the drafts),
// and a review. POST /api/nis2/incidents, PUT /api/nis2/incidents/:id (Admin).
// Threat texts come from scanned devices: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const SEVERITIES = ['low', 'medium', 'high', 'critical'];
    const STEPS = 4;
    const state = { slot: null, step: 1, form: null, countries: [], threats: [], busy: false, editId: null, onDone: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    // Unix seconds <-> the value of an <input type="datetime-local"> (local time)
    function toInput(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '';
        const d = new Date(n * 1000);
        const pad = v => String(v).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }

    function fromInput(value) {
        if (!value) return null;
        const ms = new Date(value).getTime();
        return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
    }

    function countryName(c) {
        const names = (c && c.name) || {};
        return names[window.currentLang] || names.en || c.country;
    }

    function readStep() {
        const q = sel => state.slot && state.slot.querySelector(sel);
        const f = state.form;
        if (state.step === 1) {
            f.title = (q('#nis2-w-title') || {}).value || '';
            f.description = (q('#nis2-w-description') || {}).value || '';
            f.severity = (q('#nis2-w-severity') || {}).value || 'medium';
            f.country = (q('#nis2-w-country') || {}).value || '';
        } else if (state.step === 2) {
            f.detected_at = fromInput((q('#nis2-w-detected') || {}).value);
            f.confirmed_at = fromInput((q('#nis2-w-confirmed') || {}).value);
        } else if (state.step === 3 && state.slot) {
            f.threat_ids = Array.from(state.slot.querySelectorAll('input[data-threat]:checked')).map(el => Number(el.getAttribute('data-threat')));
        }
    }

    function stepError() {
        const f = state.form;
        if (state.step === 1 && !f.title.trim()) return t('nis2.wizard.need_title');
        if (state.step === 1 && !f.country) return t('nis2.wizard.need_country');
        if (state.step === 2 && f.confirmed_at && f.detected_at && f.confirmed_at < f.detected_at) return t('nis2.wizard.confirmed_before');
        return '';
    }

    function stepWhat() {
        const f = state.form;
        const countries = state.countries.map(c => `<option value="${esc(c.country)}" ${f.country === c.country ? 'selected' : ''}>${esc(countryName(c))} — ${esc(c.authority && c.authority.name)}</option>`).join('');
        const severities = SEVERITIES.map(s => `<option value="${s}" ${f.severity === s ? 'selected' : ''}>${esc(t('nis2.severity.' + s))}</option>`).join('');
        return `<div class="nis2-form">
            <label>${esc(t('nis2.wizard.title'))}<input id="nis2-w-title" type="text" maxlength="200" value="${esc(f.title)}" autocomplete="off"></label>
            <label>${esc(t('nis2.wizard.severity'))}<select id="nis2-w-severity">${severities}</select></label>
            <label>${esc(t('nis2.wizard.country'))}<select id="nis2-w-country"><option value="">—</option>${countries}</select></label>
        </div>
        <label class="nis2-field">${esc(t('nis2.wizard.description'))}<textarea id="nis2-w-description" rows="5" maxlength="10000">${esc(f.description)}</textarea></label>
        ${state.countries.length ? '' : `<p class="compliance-missing">${esc(t('nis2.wizard.no_countries'))}</p>`}`;
    }

    function stepWhen() {
        const f = state.form;
        return `<p class="vuln-banner vuln-banner-info" role="note">${esc(t('nis2.wizard.when_help'))}</p>
        <div class="nis2-form">
            <label>${esc(t('nis2.wizard.detected'))}<input id="nis2-w-detected" type="datetime-local" value="${esc(toInput(f.detected_at))}"></label>
            <label>${esc(t('nis2.wizard.confirmed'))}<input id="nis2-w-confirmed" type="datetime-local" value="${esc(toInput(f.confirmed_at))}"></label>
        </div>`;
    }

    function threatRow(x, checked) {
        const type = x.threat_type ? (window.tOpt('threat_title_' + String(x.threat_type).toLowerCase()) || x.threat_type) : '';
        const severity = x.severity ? (window.tOpt('nis2.severity.' + String(x.severity).toLowerCase()) || x.severity) : '';
        const text = [x.created_at, type, x.source_ip, x.hostname, severity].filter(Boolean).join(' — ');
        return `<label><input type="checkbox" data-threat="${Number(x.id)}" ${checked ? 'checked' : ''}> <span>#${Number(x.id)} ${esc(text)}</span></label>`;
    }

    function stepThreats() {
        const linked = new Set(state.form.threat_ids || []);
        const shown = new Set();
        const rows = state.threats.map(x => {
            shown.add(Number(x.id));
            return threatRow(x, linked.has(Number(x.id)));
        });
        // linked threats no longer active stay linked
        linked.forEach(id => {
            if (!shown.has(id)) rows.push(threatRow({ id }, true));
        });
        const list = rows.length ? rows.join('') : `<p class="vuln-muted">${esc(t('nis2.wizard.no_threats'))}</p>`;
        return `<p class="vuln-muted">${esc(t('nis2.wizard.threats_help'))}</p><div class="nis2-threat-pick">${list}</div>`;
    }

    function stepReview() {
        const f = state.form;
        const c = state.countries.find(x => x.country === f.country);
        const when = s => (s ? new Date(s * 1000).toLocaleString(window.currentLang || undefined) : '—');
        const rows = [
            ['nis2.wizard.title', f.title], ['nis2.wizard.severity', t('nis2.severity.' + f.severity)],
            ['nis2.wizard.country', c ? `${countryName(c)} — ${c.authority.name}` : f.country],
            ['nis2.wizard.detected', when(f.detected_at)], ['nis2.wizard.confirmed', f.confirmed_at ? when(f.confirmed_at) : t('nis2.wizard.not_confirmed')],
            ['nis2.wizard.threats', String((f.threat_ids || []).length)]
        ].map(([k, v]) => `<tr><th scope="row">${esc(t(k))}</th><td>${esc(v)}</td></tr>`).join('');
        return `<table class="vuln-table"><tbody>${rows}</tbody></table>
            ${f.confirmed_at ? '' : `<p class="compliance-missing">${esc(t('nis2.wizard.no_countdown'))}</p>`}`;
    }

    function render() {
        if (!state.slot) return;
        const body = [stepWhat, stepWhen, stepThreats, stepReview][state.step - 1]();
        const last = state.step === STEPS;
        state.slot.innerHTML = `
            <section class="settings-card nis2-wizard">
                <h3>${esc(t(state.editId ? 'nis2.wizard.edit_title' : 'nis2.wizard.new_title'))}</h3>
                <p class="vuln-muted">${esc(t('nis2.wizard.step', { n: state.step, total: STEPS }))} — ${esc(t('nis2.wizard.step' + state.step))}</p>
                ${body}
                <div class="nis2-actions">
                    <button type="button" class="btn" data-on-click="Omnia.nis2.wizard.cancel">${esc(t('nis2.wizard.cancel'))}</button>
                    ${state.step > 1 ? `<button type="button" class="btn" data-on-click="Omnia.nis2.wizard.back">${esc(t('nis2.back'))}</button>` : ''}
                    <button type="button" class="btn btn-primary" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.nis2.wizard.${last ? 'save' : 'next'}">${esc(t(last ? 'nis2.wizard.save' : 'nis2.wizard.next'))}</button>
                </div>
            </section>`;
    }

    function next() {
        readStep();
        const error = stepError();
        if (error) {
            toast(error, 'error');
            return;
        }
        state.step = Math.min(STEPS, state.step + 1);
        render();
    }

    function back() {
        readStep();
        state.step = Math.max(1, state.step - 1);
        render();
    }

    function cancel() {
        const done = state.onDone;
        state.slot = null;
        if (typeof done === 'function') done(null);
    }

    const ERRORS = {
        bad_title: 'nis2.wizard.need_title', bad_country: 'nis2.wizard.need_country', bad_time: 'nis2.wizard.bad_time',
        confirmed_before_detected: 'nis2.wizard.confirmed_before', full: 'nis2.wizard.full',
        bad_description: 'nis2.error.bad_description', bad_severity: 'nis2.error.bad_severity', bad_threats: 'nis2.error.bad_threats',
        bad_json: 'nis2.error.bad_json', not_found: 'nis2.error.not_found'
    };

    async function save() {
        if (state.busy) return;
        const f = state.form;
        const body = { title: f.title, description: f.description, country: f.country, severity: f.severity, detected_at: f.detected_at, confirmed_at: f.confirmed_at, threat_ids: f.threat_ids || [] };
        state.busy = true;
        render();
        try {
            const saved = state.editId
                ? await Omnia.api.put(`/api/nis2/incidents/${encodeURIComponent(state.editId)}`, body)
                : await Omnia.api.post('/api/nis2/incidents', body);
            toast(t('nis2.wizard.saved'), 'success');
            state.busy = false;
            const done = state.onDone;
            state.slot = null;
            if (typeof done === 'function') done(saved);
            return;
        } catch (e) {
            console.debug('NIS2 incident not saved', e);
            const code = e && e.code;
            if (!e || e.status !== 403) toast(t(ERRORS[code] || 'nis2.wizard.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function open(slot, incident, onDone) {
        state.slot = slot;
        state.step = 1;
        state.busy = false;
        state.onDone = onDone;
        state.editId = incident ? incident.id : null;
        state.form = incident
            ? { title: incident.title || '', description: incident.description || '', severity: incident.severity || 'medium', country: incident.country || '',
                detected_at: incident.detected_at || null, confirmed_at: incident.confirmed_at || null, threat_ids: (incident.threat_ids || []).map(Number) }
            : { title: '', description: '', severity: 'medium', country: '', detected_at: Math.floor(Date.now() / 1000), confirmed_at: null, threat_ids: [] };
        slot.innerHTML = `<p>${esc(t('loading'))}</p>`;
        const [countries, threats] = await Promise.all([
            Omnia.api.get('/api/nis2/countries').catch(() => null),
            Omnia.api.get('/api/security/threats').catch(() => null)
        ]);
        state.countries = (countries && Array.isArray(countries.countries)) ? countries.countries : [];
        const list = Array.isArray(threats) ? threats : (threats && Array.isArray(threats.threats) ? threats.threats : []);
        state.threats = list.slice(0, 100);
        if (!state.form.country && state.countries.length === 1) state.form.country = state.countries[0].country;
        render();
    }

    window.Omnia = window.Omnia || {};
    Omnia.nis2 = Omnia.nis2 || {};
    Omnia.nis2.wizard = { open, next, back, cancel, save };
})(window);
