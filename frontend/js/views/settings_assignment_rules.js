// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: Settings → Automations → "Assignment rules" (device_assignment activity)
// A rule maps an IPv4 subnet (CIDR) to a department; the most specific rule wins on the server.
// GET /api/automations/assignment-rules (everyone), POST / DELETE (Admin only, the server enforces it too).
// Rendered into #assignment-rules-section of the Automations card (settings_automations.js).
// Department names and the creator come from the database: every API value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    'use strict';

    const ENDPOINT = '/api/automations/assignment-rules';
    const MIN_PREFIX = 8;
    const MAX_PREFIX = 32;
    const CIDR_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

    const esc = (value) => escapeHTML(value);

    const state = {
        rules: [],
        departments: [],
        status: 'loading', // loading | ok | error | unavailable
        draft: { cidr: '', department: '' },
        cidrInvalid: false,
        saving: false,
        deleting: new Set()
    };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    // IPv4 CIDR with a prefix of 8..32; the server checks again and normalises the network address
    function isValidCidr(text) {
        const match = CIDR_PATTERN.exec(String(text || '').trim());
        if (!match) return false;
        const octets = match.slice(1, 5).map(Number);
        const prefix = Number(match[5]);
        return octets.every(o => o >= 0 && o <= 255) && prefix >= MIN_PREFIX && prefix <= MAX_PREFIX;
    }

    function formatTime(iso) {
        if (!iso) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return String(iso);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderRule(rule) {
        const busy = state.deleting.has(Number(rule.id)) ? 'disabled' : '';
        const remove = isAdmin()
            ? `<button type="button" class="btn btn-sm btn-ghost" ${busy} data-on-click="OmniaAssignmentRules.remove" data-args='[${Number(rule.id)}]'>${t('assignment_rules.delete')}</button>`
            : '';
        const meta = [formatTime(rule.created_at), rule.created_by ? String(rule.created_by) : ''].filter(Boolean).join(' · ');
        return `
            <li class="assignment-rule">
                <code class="assignment-rule-cidr">${esc(rule.cidr)}</code>
                <span class="assignment-rule-arrow" aria-hidden="true">→</span>
                <strong class="assignment-rule-department">${esc(rule.department)}</strong>
                <span class="assignment-rule-meta">${esc(meta)}</span>
                ${remove}
            </li>`;
    }

    function renderList() {
        if (state.status === 'loading') return `<p class="assignment-rules-state">${t('loading')}</p>`;
        if (state.status === 'unavailable') return `<p class="assignment-rules-state">${t('assignment_rules.unavailable')}</p>`;
        if (state.status === 'error') {
            return `<div class="assignment-rules-state assignment-rules-error" role="alert">
                <p>${t('assignment_rules.load_error')}</p>
                <button type="button" class="btn" data-on-click="OmniaAssignmentRules.load">${t('assignment_rules.retry')}</button>
            </div>`;
        }
        if (!state.rules.length) return `<p class="assignment-rules-state">${t('assignment_rules.empty')}</p>`;
        return `<ul class="assignment-rules-list">${state.rules.map(renderRule).join('')}</ul>`;
    }

    function renderForm() {
        if (!isAdmin() || state.status !== 'ok') return '';
        const options = state.departments.map(name =>
            `<option value="${esc(name)}" ${name === state.draft.department ? 'selected' : ''}>${esc(name)}</option>`
        ).join('');
        const noDepartments = state.departments.length === 0;
        const disabled = state.saving || noDepartments ? 'disabled' : '';
        return `
            <form class="assignment-rules-form" autocomplete="off" data-on-submit="OmniaAssignmentRules.add" data-prevent="1">
                <label class="assignment-rules-field">
                    <span>${t('assignment_rules.cidr_label')}</span>
                    <input type="text" id="assignment-rule-cidr" class="${state.cidrInvalid ? 'is-invalid' : ''}" spellcheck="false" inputmode="decimal"
                        placeholder="192.0.2.0/24" value="${esc(state.draft.cidr)}"
                        aria-invalid="${state.cidrInvalid ? 'true' : 'false'}" aria-describedby="assignment-rule-cidr-hint"
                        data-on-input="OmniaAssignmentRules.setDraft" data-args='["cidr","$value"]'>
                </label>
                <label class="assignment-rules-field">
                    <span>${t('assignment_rules.department_label')}</span>
                    <select id="assignment-rule-department" ${noDepartments ? 'disabled' : ''}
                        data-on-change="OmniaAssignmentRules.setDraft" data-args='["department","$value"]'>
                        <option value="">${t('assignment_rules.department_choose')}</option>
                        ${options}
                    </select>
                </label>
                <button type="submit" class="btn btn-primary" ${disabled}>${t('assignment_rules.add')}</button>
            </form>
            <p id="assignment-rule-cidr-hint" class="assignment-rules-hint${state.cidrInvalid ? ' is-error' : ''}">${state.cidrInvalid ? t('assignment_rules.cidr_invalid') : t('assignment_rules.cidr_hint')}</p>
            ${noDepartments ? `<p class="assignment-rules-hint is-error">${t('assignment_rules.no_departments')}</p>` : ''}`;
    }

    function render() {
        const root = document.getElementById('assignment-rules-section');
        if (!root) return;
        root.innerHTML = `
            <section class="assignment-rules">
                <h4>${t('assignment_rules.title')}</h4>
                <p class="assignment-rules-desc">${t('assignment_rules.description')}</p>
                ${renderList()}
                ${renderForm()}
            </section>`;
    }

    // --- data ----------------------------------------------------------------------------------

    async function loadDepartments() {
        try {
            const body = await Omnia.api.get('/api/departments', { orNull: true });
            return Array.isArray(body) ? body.filter(n => typeof n === 'string' && n.trim()) : [];
        } catch (e) {
            console.debug('Assignment rules: loading departments failed', e);
            return [];
        }
    }

    async function load() {
        if (!document.getElementById('assignment-rules-section')) return;
        state.status = 'loading';
        render();
        try {
            const [res, departments] = await Promise.all([Omnia.api.get(ENDPOINT, { withStatus: true }), isAdmin() ? loadDepartments() : Promise.resolve([])]);
            state.departments = departments;
            // 404: this server does not offer assignment rules yet
            if (res.status === 404) {
                state.status = 'unavailable';
            } else if (!res.ok) {
                throw new Error('HTTP ' + res.status);
            } else {
                const body = res.data;
                state.rules = Array.isArray(body && body.rules) ? body.rules : [];
                state.status = 'ok';
            }
        } catch (e) {
            console.debug('Assignment rules: loading failed', e);
            state.status = 'error';
        }
        render();
    }

    // Server error text is a fixed English sentence ({"detail": "..."}); shown escaped by showToast
    function errorDetail(body) {
        return body && typeof body.detail === 'string' ? window.serverText(body.detail_msg, body.detail) : '';
    }

    function setDraft(name, value) {
        if (name !== 'cidr' && name !== 'department') return;
        state.draft = { ...state.draft, [name]: String(value || '') };
        if (name === 'cidr' && state.cidrInvalid && isValidCidr(value)) {
            state.cidrInvalid = false;
            const input = document.getElementById('assignment-rule-cidr');
            if (input) {
                input.classList.remove('is-invalid');
                input.setAttribute('aria-invalid', 'false');
            }
            const hint = document.getElementById('assignment-rule-cidr-hint');
            if (hint) {
                hint.classList.remove('is-error');
                hint.textContent = t('assignment_rules.cidr_hint');
            }
        }
    }

    async function add() {
        if (!isAdmin() || state.saving) return;
        const cidr = state.draft.cidr.trim();
        const department = state.draft.department;
        if (!isValidCidr(cidr)) {
            state.cidrInvalid = true;
            render();
            const input = document.getElementById('assignment-rule-cidr');
            if (input) input.focus();
            return;
        }
        if (!department || !state.departments.includes(department)) {
            toast(t('assignment_rules.department_required'), 'warning');
            return;
        }
        state.saving = true;
        render();
        try {
            const res = await Omnia.api.post(ENDPOINT, { cidr, department }, { withStatus: true });
            if (res.status === 400) {
                const detail = errorDetail(res.data);
                toast(t('assignment_rules.rejected') + (detail ? ' (' + detail + ')' : ''), 'error');
            } else if (res.ok) {
                const rule = res.data;
                toast(t('assignment_rules.added', { cidr: rule.cidr || cidr, department: rule.department || department }), 'success');
                state.draft = { cidr: '', department: '' };
                state.cidrInvalid = false;
                state.saving = false;
                await load();
                return;
            } else if (res.status !== 403) {
                // 403 is already explained by Omnia.api (api_client.js)
                throw new Error('HTTP ' + res.status);
            }
        } catch (e) {
            console.debug('Assignment rules: saving failed', e);
            toast(t('assignment_rules.save_error'), 'error');
        }
        state.saving = false;
        render();
    }

    async function remove(id) {
        const ruleId = Number(id);
        if (!isAdmin() || !Number.isInteger(ruleId) || state.deleting.has(ruleId)) return;
        const rule = state.rules.find(r => Number(r.id) === ruleId);
        if (!rule) return;
        const ok = await window.showConfirmDialog({
            title: t('assignment_rules.delete_title'),
            message: t('assignment_rules.delete_message', { cidr: String(rule.cidr), department: String(rule.department) }),
            confirmText: t('assignment_rules.delete'),
            variant: 'danger',
            icon: '🗑️'
        });
        if (!ok) return;
        state.deleting.add(ruleId);
        render();
        try {
            const res = await Omnia.api.delete(ENDPOINT + '/' + ruleId, undefined, { withStatus: true });
            if (res.ok || res.status === 404) {
                // 404: already gone, the list is refreshed either way
                state.rules = state.rules.filter(r => Number(r.id) !== ruleId);
                toast(t('assignment_rules.deleted'), 'success');
            } else if (res.status !== 403) {
                throw new Error('HTTP ' + res.status);
            }
        } catch (e) {
            console.debug('Assignment rules: deleting failed', e);
            toast(t('assignment_rules.delete_error'), 'error');
        }
        state.deleting.delete(ruleId);
        render();
    }

    window.OmniaAssignmentRules = { load, add, remove, setDraft, isValidCidr };
    Omnia.settings.loadAssignmentRules = load;
})();
