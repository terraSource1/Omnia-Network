// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Conformità: the incident response plan (an Admin-maintained text, printed in the ACN
// inspection pack). GET /api/compliance/incident-plan; PUT (Admin) {text} up to 20000 characters.
// Other roles read it. The text is shown escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MAX_CHARS = 20000;
    const state = { slot: null, plan: null, busy: false, onChange: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function updated(p) {
        const at = Number(p && p.updated_at);
        if (!Number.isFinite(at) || at <= 0) return '';
        return t('compliance.plan.updated', { date: new Date(at * 1000).toLocaleString(window.currentLang || undefined), user: (p && p.updated_by) || '—' });
    }

    function render() {
        if (!state.slot) return;
        if (!state.plan) {
            state.slot.innerHTML = '';
            return;
        }
        const text = String(state.plan.text || '');
        const body = isAdmin()
            ? `<textarea id="compliance-plan-text" class="compliance-plan-text" rows="10" maxlength="${MAX_CHARS}" spellcheck="true"
                   aria-label="${esc(t('compliance.plan.title'))}" ${state.busy ? 'disabled' : ''}>${esc(text)}</textarea>
               <button type="button" class="btn btn-primary" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.compliance.plan.save">${esc(t('compliance.plan.save'))}</button>`
            : (text.trim() ? `<pre class="compliance-plan-read">${esc(text)}</pre>` : `<p class="compliance-missing">${esc(t('compliance.detail.incident_plan_none'))}</p>`);
        state.slot.innerHTML = `
            <section class="settings-card compliance-plan">
                <h3>${esc(t('compliance.plan.title'))}</h3>
                <p class="vuln-muted">${esc(t('compliance.plan.help'))}</p>
                ${body}
                <p class="vuln-muted">${esc(updated(state.plan))}</p>
            </section>`;
    }

    async function save() {
        if (!isAdmin() || state.busy || !state.slot) return;
        const area = state.slot.querySelector('#compliance-plan-text');
        const text = area ? area.value : '';
        if (text.length > MAX_CHARS) {
            toast(t('compliance.plan.too_long'), 'error');
            return;
        }
        state.busy = true;
        render();
        try {
            state.plan = await Omnia.api.put('/api/compliance/incident-plan', { text });
            toast(t('compliance.plan.saved'), 'success');
            if (typeof state.onChange === 'function') state.onChange();
        } catch (e) {
            console.debug('Incident plan not saved', e);
            if (!e || e.status !== 403) toast(t('compliance.plan.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function mount(slot, onChange) {
        state.slot = slot;
        state.onChange = onChange;
        if (!state.plan) state.plan = await Omnia.api.get('/api/compliance/incident-plan').catch(() => null);
        render();
    }

    Omnia.compliance = Omnia.compliance || {};
    Omnia.compliance.plan = { mount, save };
})(window);
