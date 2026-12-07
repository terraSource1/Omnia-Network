// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 19f): the form to add or edit a Linux server read over SSH
// (Admin). Authentication is two explicit choices: Omnia's key (recommended, nothing stored) or
// the password of the server account, whose field appears only for that choice and says it is
// never the Omnia password. A password is write-only: the server never returns it, an empty
// field keeps the stored one. A new server suggests the account the preparation block creates. The secret field is type="text" class="omnia-secret"
// (no browser may save it). Server values go into inputs through `.value`, never through HTML.
// Paths and field names live in views/host_inventory_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const SECRET = 'class="omnia-secret" autocomplete="off" spellcheck="false"';
    // the account views/ssh_prepare.js creates on the server
    const PREPARED_ACCOUNT = 'omnia-inventory';
    const form = { id: null, saving: false };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function slot() {
        return Omnia.hostInventory.ssh && Omnia.hostInventory.ssh.formSlot();
    }

    function field(name) {
        return document.getElementById('ssh-inv-form-' + name);
    }

    function html(editing, passwordSet) {
        const kept = editing && passwordSet ? `<small class="endpoint-muted">${esc(t('ssh_inventory.form.password_kept'))}</small>` : '';
        return `
            <form class="glass-panel endpoint-form" data-on-submit="Omnia.hostInventory.sshForm.save" data-prevent="1" autocomplete="off">
                <h4>${esc(editing ? t('ssh_inventory.form.edit_title') : t('ssh_inventory.form.add_title'))}</h4>
                <p class="endpoint-muted">${esc(t('ssh_inventory.form.read_only_note'))}</p>
                <div class="endpoint-grid">
                    <label><span>${esc(t('ssh_inventory.form.name'))}</span><input type="text" id="ssh-inv-form-name" maxlength="80" autocomplete="off"></label>
                    <label><span>${esc(t('ssh_inventory.form.address'))}</span><input type="text" id="ssh-inv-form-address" maxlength="253" required autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('ssh_inventory.form.port'))}</span><input type="number" id="ssh-inv-form-port" min="1" max="65535" value="22"></label>
                    <label><span>${esc(t('ssh_inventory.form.username'))}</span><input type="text" id="ssh-inv-form-username" maxlength="64" required autocomplete="off" spellcheck="false"></label>
                </div>
                <fieldset class="hinv-auth-choice">
                    <legend>${esc(t('ssh_inventory.form.auth'))}</legend>
                    <label><input type="radio" name="ssh-inv-form-auth" id="ssh-inv-form-auth-key" value="key" checked
                        data-on-change="Omnia.hostInventory.sshForm.authChanged"> ${esc(t('ssh_inventory.auth.choice_key'))}</label>
                    <label><input type="radio" name="ssh-inv-form-auth" id="ssh-inv-form-auth-password" value="password"
                        data-on-change="Omnia.hostInventory.sshForm.authChanged"> ${esc(t('ssh_inventory.auth.choice_password'))}</label>
                </fieldset>
                <label id="ssh-inv-form-password-row" class="hinv-password-row" hidden><span>${esc(t('ssh_inventory.form.password'))}</span>
                    <input type="text" ${SECRET} id="ssh-inv-form-password" maxlength="256" aria-describedby="ssh-inv-form-password-help">
                    <small class="endpoint-muted" id="ssh-inv-form-password-help">${esc(t('ssh_inventory.form.password_help'))}</small>${kept}</label>
                <label><input type="checkbox" id="ssh-inv-form-enabled" checked> ${esc(t('ssh_inventory.form.enabled'))}</label>
                <p class="endpoint-muted">${esc(t('ssh_inventory.form.account_help'))}</p>
                <p class="endpoint-bad" id="ssh-inv-form-error" role="alert"></p>
                <div class="endpoint-actions">
                    <button type="submit" class="btn btn-primary" id="ssh-inv-form-save">${esc(t('ssh_inventory.form.save'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.hostInventory.sshForm.close">${esc(t('ssh_inventory.form.cancel'))}</button>
                </div>
            </form>`;
    }

    function usesPassword() {
        const choice = field('auth-password');
        return !!(choice && choice.checked);
    }

    /// The password field is shown only for the server account's password.
    function authChanged() {
        const row = field('password-row');
        if (row) row.hidden = !usesPassword();
    }

    function open(host) {
        const target = slot();
        if (!target) return;
        const editing = !!(host && host.id);
        form.id = editing ? host.id : null;
        target.innerHTML = html(editing, editing && host.passwordSet);
        if (editing) {
            field('name').value = host.name || '';
            field('address').value = host.address || '';
            field('port').value = host.port || 22;
            field('username').value = host.username || '';
            field('auth-key').checked = host.auth !== 'password';
            field('auth-password').checked = host.auth === 'password';
            field('enabled').checked = !!host.enabled;
        } else {
            field('username').value = PREPARED_ACCOUNT;
        }
        authChanged();
        if (target.scrollIntoView) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        field('address').focus();
    }

    function close() {
        const target = slot();
        if (target) target.innerHTML = '';
        form.id = null;
    }

    function values() {
        return {
            name: field('name').value.trim(),
            address: field('address').value.trim(),
            port: Number(field('port').value) || 22,
            username: field('username').value.trim(),
            auth: usesPassword() ? 'password' : 'key',
            password: field('password').value,
            enabled: field('enabled').checked
        };
    }

    async function save() {
        if (form.saving) return;
        const body = values();
        const error = field('error');
        if (!body.address || !body.username) {
            error.textContent = t(body.address ? 'ssh_inventory.form.error.invalid_username' : 'ssh_inventory.form.error.invalid_address');
            return;
        }
        form.saving = true;
        field('save').disabled = true;
        try {
            await Omnia.hostInventory.api.saveSshHost(form.id, body);
            if (typeof window.showToast === 'function') window.showToast(t('ssh_inventory.form.saved'), 'success', 4500);
            close();
            await Omnia.hostInventory.ssh.load();
        } catch (e) {
            console.debug('SSH inventory form: not saved', e);
            if (field('error')) field('error').textContent = Omnia.hostInventory.api.formErrorText(e && e.code);
            if (field('save')) field('save').disabled = false;
        }
        form.saving = false;
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.sshForm = { open, close, save, authChanged, current: () => ({ ...form }) };
})(window);
