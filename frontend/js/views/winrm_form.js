// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: the form to add or edit a Windows PC checked over WinRM (Admin).
// POST /api/winrm/hosts creates, PUT /api/winrm/hosts/:id changes. The password is write-only:
// the server never returns it, an empty field keeps the stored one. Secret fields are
// type="text" class="omnia-secret" (no browser may save them). Server values go into inputs
// through `.value`, never through HTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/winrm/hosts';
    const SECRET = 'class="omnia-secret" autocomplete="off" spellcheck="false"';
    // literal key table (the unused-key check reads keys as written)
    const INPUT_ERRORS = {
        invalid_host: 'winrm.form.error.invalid_host', invalid_port: 'winrm.form.error.invalid_port',
        invalid_username: 'winrm.form.error.invalid_username', password_required: 'winrm.form.error.password_required',
        invalid_password: 'winrm.form.error.invalid_password', invalid_fingerprint: 'winrm.form.error.invalid_fingerprint',
        too_many_hosts: 'winrm.form.error.too_many_hosts'
    };
    const form = { id: null, saving: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function slot() {
        return Omnia.endpoint.winrm && Omnia.endpoint.winrm.formSlot();
    }

    function field(name) {
        return document.getElementById('winrm-form-' + name);
    }

    function html(editing) {
        return `
            <form class="glass-panel endpoint-form" data-on-submit="Omnia.endpoint.winrmForm.save" data-prevent="1" autocomplete="off">
                <h4>${esc(editing ? t('winrm.form.edit_title') : t('winrm.form.add_title'))}</h4>
                <p class="endpoint-muted">${esc(t('winrm.form.read_only_note'))}</p>
                <div class="endpoint-grid">
                    <label><span>${esc(t('winrm.form.name'))}</span><input type="text" id="winrm-form-name" maxlength="80" autocomplete="off"></label>
                    <label><span>${esc(t('winrm.form.host'))}</span><input type="text" id="winrm-form-host" maxlength="253" required autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('winrm.form.port'))}</span><input type="number" id="winrm-form-port" min="1" max="65535" value="5986"></label>
                    <label><span>${esc(t('winrm.form.username'))}</span><input type="text" id="winrm-form-username" maxlength="104" required autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('winrm.form.password'))}</span><input type="text" ${SECRET} id="winrm-form-password" maxlength="256">
                        ${editing ? `<small class="endpoint-muted">${esc(t('winrm.form.password_kept'))}</small>` : ''}</label>
                    <label><span>${esc(t('winrm.form.fingerprint'))}</span><input type="text" id="winrm-form-fingerprint" maxlength="100" autocomplete="off" spellcheck="false">
                        <small class="endpoint-muted">${esc(t('winrm.form.fingerprint_help'))}</small></label>
                </div>
                <label><input type="checkbox" id="winrm-form-enabled" checked> ${esc(t('winrm.form.enabled'))}</label>
                <p class="endpoint-muted">${esc(t('winrm.form.account_help'))}</p>
                <p class="endpoint-bad" id="winrm-form-error" role="alert"></p>
                <div class="endpoint-actions">
                    <button type="submit" class="btn btn-primary" id="winrm-form-save">${esc(t('winrm.form.save'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmForm.close">${esc(t('winrm.form.cancel'))}</button>
                </div>
            </form>`;
    }

    function open(host) {
        const target = slot();
        if (!target) return;
        const editing = !!(host && host.id);
        form.id = editing ? host.id : null;
        if (Omnia.endpoint.winrmPrepare) Omnia.endpoint.winrmPrepare.close();
        target.innerHTML = html(editing);
        if (editing) {
            field('name').value = host.name || '';
            field('host').value = host.host || '';
            field('port').value = host.port || 5986;
            field('username').value = host.username || '';
            field('fingerprint').value = host.cert_sha256 || '';
            field('enabled').checked = !!host.enabled;
        }
        field('host').focus();
    }

    function close() {
        const target = slot();
        if (target) target.innerHTML = '';
        form.id = null;
    }

    async function save() {
        if (form.saving) return;
        const body = {
            name: field('name').value.trim(),
            host: field('host').value.trim(),
            port: Number(field('port').value) || 5986,
            username: field('username').value.trim(),
            cert_sha256: field('fingerprint').value.trim(),
            enabled: field('enabled').checked
        };
        const password = field('password').value;
        if (password) body.password = password;
        form.saving = true;
        field('save').disabled = true;
        try {
            if (form.id) await Omnia.api.put(`${BASE}/${Number(form.id)}`, body);
            else await Omnia.api.post(BASE, body);
            if (typeof window.showToast === 'function') window.showToast(t('winrm.form.saved'), 'success', 4500);
            close();
            Omnia.endpoint.winrm.load();
        } catch (e) {
            console.debug('WinRM form: not saved', e);
            const key = e && INPUT_ERRORS[e.detail];
            const error = field('error');
            if (error) error.textContent = key ? t(key) : t('winrm.form.save_error');
            if (field('save')) field('save').disabled = false;
        }
        form.saving = false;
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.winrmForm = { open, close, save };
})(window);
