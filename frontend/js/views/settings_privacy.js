// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings → Privacy (session 20a, GDPR), Admin only:
// - how long each kind of personal data is kept (GET/PUT /api/privacy/retention), applied by the
//   weekly housekeeping run; 0 days keeps a kind for ever;
// - one person's data: export as JSON (POST /api/privacy/person/export) and erasure
//   (POST /api/privacy/person/erase, the name typed twice and a confirm dialog). Names go in the
//   body, never in the URL. What Omnia stores: docs/PRIVACY_BY_DESIGN.md.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const RETENTION = '/api/privacy/retention';
    const EXPORT = '/api/privacy/person/export';
    const ERASE = '/api/privacy/person/erase';
    // refusal codes of backend/src/privacy/routes.rs
    const ERROR_KEYS = {
        invalid_input: 'privacy.error.invalid_input',
        confirm_mismatch: 'privacy.error.confirm_mismatch',
        person_not_found: 'privacy.error.person_not_found',
        reserved_name: 'privacy.error.reserved_name',
        ambiguous_name: 'privacy.error.ambiguous_name',
        last_admin: 'privacy.error.last_admin',
        cannot_erase_self: 'privacy.error.cannot_erase_self',
        audit_chain_broken: 'privacy.error.audit_chain_broken',
        storage_error: 'privacy.error.storage_error'
    };
    // the kinds of backend/src/privacy/retention.rs KINDS
    const KIND_KEYS = {
        sessions: 'privacy.kind.sessions',
        login_addresses: 'privacy.kind.login_addresses',
        evaluations: 'privacy.kind.evaluations',
        maintenance_checks: 'privacy.kind.maintenance_checks',
        calendar: 'privacy.kind.calendar',
        print_log: 'privacy.kind.print_log',
        scan_history: 'privacy.kind.scan_history',
        revoked_agents: 'privacy.kind.revoked_agents',
        audit_text_log: 'privacy.kind.audit_text_log',
        audit_chain: 'privacy.kind.audit_chain'
    };
    const has = (map, key) => Object.prototype.hasOwnProperty.call(map, key);

    let state = { settings: null, busy: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success');
    }

    function errorText(err) {
        const code = err && err.code;
        return has(ERROR_KEYS, code) ? t(ERROR_KEYS[code]) : t('privacy.error.generic');
    }

    function root() {
        return document.getElementById('privacy-root');
    }

    function kindRow(kind) {
        const id = `privacy-days-${kind.id}`;
        return `<tr>
                <td><label for="${esc(id)}">${esc(has(KIND_KEYS, kind.id) ? t(KIND_KEYS[kind.id]) : kind.id)}</label></td>
                <td><input type="number" id="${esc(id)}" class="privacy-days" data-kind="${esc(kind.id)}" min="0" max="${esc(state.settings.max_days)}"
                           step="1" value="${esc(kind.days)}" ${state.busy ? 'disabled' : ''}></td>
                <td class="privacy-muted">${esc(t('privacy.retention.default_min', { def: kind.default_days, min: kind.min_days }))}</td>
            </tr>`;
    }

    function lastRunText(last) {
        if (!last || !last.at) return t('privacy.retention.never_run');
        const total = Object.values(last.deleted || {}).reduce((sum, n) => sum + (Number(n) || 0), 0);
        const key = last.result === 'ok' ? 'privacy.retention.last_run' : 'privacy.retention.last_run_failed';
        return t(key, { when: new Date(last.at).toLocaleString(window.currentLang || 'it'), count: total });
    }

    function retentionCard() {
        const s = state.settings;
        if (!s) return `<p class="privacy-muted">${esc(t('privacy.loading'))}</p>`;
        return `
            <label class="privacy-switch">
                <input type="checkbox" id="privacy-retention-enabled" ${s.enabled ? 'checked' : ''} ${state.busy ? 'disabled' : ''}>
                <span>${esc(t('privacy.retention.enabled'))}</span>
            </label>
            <table class="privacy-table">
                <thead><tr><th>${esc(t('privacy.retention.kind'))}</th><th>${esc(t('privacy.retention.days'))}</th><th></th></tr></thead>
                <tbody>${(s.kinds || []).map(kindRow).join('')}</tbody>
            </table>
            <p class="privacy-muted">${esc(t('privacy.retention.hint'))}</p>
            <p class="privacy-muted">${esc(lastRunText(s.last_run))}</p>
            <button type="button" class="btn btn-primary" data-on-click="Omnia.settings.privacy.saveRetention" ${state.busy ? 'disabled' : ''}>${esc(t('privacy.retention.save'))}</button>`;
    }

    function personCard() {
        const busy = state.busy ? 'disabled' : '';
        return `
            <p>${esc(t('privacy.person.desc'))}</p>
            <div class="privacy-person-fields">
                <label>${esc(t('privacy.person.username'))}
                    <input type="text" id="privacy-person-name" autocomplete="off" spellcheck="false" maxlength="256" ${busy}>
                </label>
                <label>${esc(t('privacy.person.confirm_name'))}
                    <input type="text" id="privacy-person-confirm" autocomplete="off" spellcheck="false" maxlength="256" ${busy}>
                </label>
            </div>
            <div class="privacy-actions">
                <button type="button" class="btn" data-on-click="Omnia.settings.privacy.exportPerson" ${busy}>${esc(t('privacy.person.export'))}</button>
                <button type="button" class="btn btn-danger" data-on-click="Omnia.settings.privacy.erasePerson" ${busy}>${esc(t('privacy.person.erase'))}</button>
            </div>
            <p class="privacy-muted">${esc(t('privacy.person.erase_hint'))}</p>
            <div id="privacy-person-result" class="privacy-result" role="status"></div>`;
    }

    function render() {
        const el = root();
        if (!el) return;
        const name = document.getElementById('privacy-person-name');
        const confirm = document.getElementById('privacy-person-confirm');
        const typed = [name ? name.value : '', confirm ? confirm.value : ''];
        el.innerHTML = `
            <div class="settings-card">
                <div class="settings-card-header"><div>
                    <h3>${esc(t('privacy.retention.title'))}</h3>
                    <p>${esc(t('privacy.retention.desc'))}</p>
                </div></div>
                ${retentionCard()}
            </div>
            <div class="settings-card">
                <div class="settings-card-header"><div>
                    <h3>${esc(t('privacy.person.title'))}</h3>
                </div></div>
                ${personCard()}
            </div>`;
        // typed names survive a redraw
        const newName = document.getElementById('privacy-person-name');
        const newConfirm = document.getElementById('privacy-person-confirm');
        if (newName) newName.value = typed[0];
        if (newConfirm) newConfirm.value = typed[1];
    }

    async function run(work) {
        if (state.busy) return;
        state.busy = true;
        render();
        try {
            await work();
        } catch (err) {
            toast(errorText(err), 'error');
        } finally {
            state.busy = false;
            render();
        }
    }

    async function load() {
        if (!isAdmin() || !root()) return;
        try {
            state.settings = await Omnia.api.get(RETENTION);
        } catch (err) {
            state.settings = null;
            toast(errorText(err), 'error');
        }
        render();
    }

    function saveRetention() {
        const days = {};
        document.querySelectorAll('.privacy-days').forEach(input => {
            days[input.getAttribute('data-kind')] = Number(input.value);
        });
        const box = document.getElementById('privacy-retention-enabled');
        const body = { enabled: !!(box && box.checked), days };
        return run(async () => {
            try {
                state.settings = await Omnia.api.put(RETENTION, body);
            } catch (err) {
                // the server refuses days below a kind's minimum or above the maximum
                if (err && err.code === 'invalid_input') return toast(t('privacy.retention.invalid'), 'error');
                throw err;
            }
            toast(t('privacy.retention.saved'), 'success');
        });
    }

    function typedName() {
        const input = document.getElementById('privacy-person-name');
        return input ? input.value.trim() : '';
    }

    function download(doc, name) {
        const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `omnia-personal-data-${name.replace(/[^A-Za-z0-9._-]/g, '') || 'user'}.json`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function exportPerson() {
        const name = typedName();
        if (!name) return toast(t(ERROR_KEYS.invalid_input), 'error');
        return run(async () => {
            const doc = await Omnia.api.post(EXPORT, { username: name });
            download(doc, name);
            toast(t('privacy.person.exported'), 'success');
        });
    }

    function showResult(report) {
        const el = document.getElementById('privacy-person-result');
        if (!el) return;
        el.innerHTML = `<p>${esc(t('privacy.person.erased', { pseudonym: report.pseudonym, deleted: report.rows_deleted, renamed: report.rows_pseudonymised, audit: report.audit_rows_pseudonymised }))}</p>
            <p>${esc(report.audit_chain_verified ? t('privacy.person.chain_ok') : t('privacy.person.chain_not_ok'))}</p>`;
    }

    async function erasePerson() {
        const name = typedName();
        const input = document.getElementById('privacy-person-confirm');
        const confirmName = input ? input.value.trim() : '';
        if (!name) return toast(t(ERROR_KEYS.invalid_input), 'error');
        if (name !== confirmName) return toast(t(ERROR_KEYS.confirm_mismatch), 'error');
        const ok = await window.showConfirmDialog({
            variant: 'danger',
            title: t('privacy.person.erase_title'),
            message: t('privacy.person.erase_confirm', { name }),
            confirmText: t('privacy.person.erase')
        });
        if (!ok) return;
        let report = null;
        await run(async () => {
            report = await Omnia.api.post(ERASE, { username: name, confirm: confirmName });
            toast(t('privacy.person.erased_toast'), 'success');
            ['privacy-person-name', 'privacy-person-confirm'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.value = '';
            });
        });
        if (report) showResult(report);
    }

    Omnia.settings.renderSettingsPrivacyTab = function(ctx) {
        return `
            <div id="settings-tab-privacy" class="settings-tab-pane ${ctx.activeTab === 'privacy' ? 'active' : ''}">
                <div id="privacy-root"></div>
            </div>`;
    };

    Omnia.settings.privacy = { load, saveRetention, exportPerson, erasePerson, render };
})(window);
