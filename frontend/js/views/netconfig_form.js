// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Network configurations: the "Add device" / "Edit device" form and the SSH host key step of the
// "Network configurations" view (netconfig_view.js gives it #nc-form-slot through mountInto; Admin only).
//   POST /api/netconfig/devices, PUT /api/netconfig/devices/:id with
//     {name, address, port, username, auth: key|password, secret?, profile, legacy_algorithms, enabled, asset_id}
//   secret is write-only: never shown, never prefilled; left empty while editing = keep the saved one.
//   POST /api/netconfig/devices/:id/hostkey/scan -> {fingerprint_sha256, key_type}
//   POST /api/netconfig/devices/:id/hostkey/accept {fingerprint_sha256}
// Secret fields are never password inputs (no browser may save an Omnia secret): a text input or, for a
// private key, a textarea, both with class="omnia-secret" (masked by CSS), autocomplete and spellcheck off.
// The host key step shows the key type and the SHA-256 fingerprint the server read and asks the admin to
// compare it with the one the device shows before accepting: a different key may be a machine in between.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MAX_NAME = 100;
    const MAX_USER = 64;
    const ADDRESS = /^[A-Za-z0-9.:\-[\]%]{1,253}$/;
    const USERNAME = /^\S{1,64}$/;
    const AUTH = ['key', 'password'];

    const state = { slot: null, editId: null, open: false, auth: 'key', saving: false, hostKey: null };

    const ui = () => Omnia.netconfig.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.netconfig.view;

    function field(sel) {
        return state.slot ? state.slot.querySelector(sel) : null;
    }

    function readValue(id) {
        const el = field(`#nc-f-${id}`);
        return el ? String(el.value === undefined || el.value === null ? '' : el.value) : '';
    }

    function readChecked(id) {
        const el = field(`#nc-f-${id}`);
        return !!(el && el.checked);
    }

    // the Omnia public key the server exposes in its settings, if any (to install on the device)
    function publicKey() {
        const s = view().settings();
        return s && typeof s.public_key === 'string' && s.public_key.trim() ? s.public_key.trim() : '';
    }

    function profileOptions(selected) {
        const table = Omnia.netconfig.labels.PROFILE;
        return Object.keys(table).map(id => `<option value="${esc(id)}"${id === selected ? ' selected' : ''}>${esc(t(table[id]))}</option>`).join('');
    }

    function authChoice(auth) {
        return AUTH.map(a => `<label class="nc-radio"><input type="radio" name="nc-f-auth" id="nc-f-auth-${esc(a)}" value="${esc(a)}"${a === auth ? ' checked' : ''}
            data-on-change="Omnia.netconfig.form.setAuth" data-args="${esc(JSON.stringify([a]))}"> ${esc(t(a === 'key' ? 'netconfig.form.auth_key' : 'netconfig.form.auth_password'))}</label>`).join('');
    }

    function keyHelp() {
        const pub = publicKey();
        const box = pub
            ? `<p>${esc(t('netconfig.form.pubkey_intro'))}</p><pre class="nc-pubkey">${esc(pub)}</pre>`
            : `<p class="vuln-muted">${esc(t('netconfig.form.pubkey_missing'))}</p>`;
        return `<div id="nc-f-help-key" class="nc-help"${state.auth === 'key' ? '' : ' hidden'}>
            <p>${esc(t('netconfig.form.auth_key_help'))}</p>${box}</div>`;
    }

    function secretFields(editing) {
        const keep = editing ? ` placeholder="${esc(t('netconfig.form.keep_secret'))}"` : '';
        return `<div id="nc-f-help-password" class="nc-help"${state.auth === 'password' ? '' : ' hidden'}>
                <p>${esc(t('netconfig.form.auth_password_help'))}</p>
                <label class="nc-field" for="nc-f-password"><span>${esc(t('netconfig.form.password'))}</span>
                    <input type="text" id="nc-f-password" class="omnia-secret" autocomplete="off" spellcheck="false"${keep}></label>
            </div>
            ${keyHelp()}
            <label class="nc-field" id="nc-f-key-row" for="nc-f-private_key"${state.auth === 'key' ? '' : ' hidden'}><span>${esc(t('netconfig.form.private_key'))}</span>
                <textarea id="nc-f-private_key" class="omnia-secret nc-secret-area" autocomplete="off" spellcheck="false" rows="5"${keep}></textarea></label>
            ${editing ? `<p class="vuln-muted">${esc(t('netconfig.form.keep_secret_help'))}</p>` : ''}`;
    }

    function formHtml(device) {
        const d = device || {};
        const editing = !!device;
        const title = editing ? t('netconfig.form.edit_title', { name: String(d.name || '') }) : t('netconfig.form.add_title');
        const port = Number(d.port) > 0 ? Number(d.port) : 22;
        const assetId = Number(d.asset_id) > 0 ? Number(d.asset_id) : '';
        return `<div class="workspace-panel nc-form">
            <h3>${esc(title)}</h3>
            <p class="vuln-banner vuln-banner-info" role="note">${esc(t('netconfig.form.read_only_user'))}</p>
            <div class="nc-form-grid">
                <label class="nc-field" for="nc-f-name"><span>${esc(t('netconfig.form.name'))}</span>
                    <input type="text" id="nc-f-name" maxlength="${MAX_NAME}" autocomplete="off" value="${esc(d.name || '')}"></label>
                <label class="nc-field" for="nc-f-address"><span>${esc(t('netconfig.form.address'))}</span>
                    <input type="text" id="nc-f-address" maxlength="253" autocomplete="off" spellcheck="false" value="${esc(d.address || '')}"></label>
                <label class="nc-field" for="nc-f-port"><span>${esc(t('netconfig.form.port'))}</span>
                    <input type="number" id="nc-f-port" min="1" max="65535" value="${port}"></label>
                <label class="nc-field" for="nc-f-username"><span>${esc(t('netconfig.form.username'))}</span>
                    <input type="text" id="nc-f-username" maxlength="${MAX_USER}" autocomplete="off" spellcheck="false" value="${esc(d.username || '')}"></label>
                <label class="nc-field" for="nc-f-profile"><span>${esc(t('netconfig.form.profile'))}</span>
                    <select id="nc-f-profile">${profileOptions(d.profile || 'cisco_ios')}</select></label>
                <label class="nc-field" for="nc-f-asset_id"><span>${esc(t('netconfig.form.asset_id'))}</span>
                    <input type="number" id="nc-f-asset_id" min="1" value="${assetId}"><small class="vuln-muted">${esc(t('netconfig.form.asset_id_help'))}</small></label>
            </div>
            <fieldset class="nc-auth">
                <legend>${esc(t('netconfig.form.auth'))}</legend>
                <div class="nc-radio-row">${authChoice(state.auth)}</div>
                ${secretFields(editing)}
            </fieldset>
            <label class="nc-check"><input type="checkbox" id="nc-f-legacy_algorithms"${d.legacy_algorithms ? ' checked' : ''}> ${esc(t('netconfig.form.legacy'))}</label>
            <p class="vuln-muted">${esc(t('netconfig.form.legacy_help'))}</p>
            <label class="nc-check"><input type="checkbox" id="nc-f-enabled"${d.enabled === false ? '' : ' checked'}> ${esc(t('netconfig.form.enabled'))}</label>
            <p id="nc-form-error" class="vuln-banner vuln-banner-warn" role="alert" hidden></p>
            <div class="nc-form-buttons">
                <button type="button" class="btn primary" ${state.saving ? 'disabled' : ''} data-on-click="Omnia.netconfig.form.save">${esc(t(editing ? 'netconfig.form.save' : 'netconfig.form.add'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.netconfig.form.close">${esc(t('netconfig.form.cancel'))}</button>
            </div>
        </div>`;
    }

    function render() {
        if (!state.slot) return;
        if (state.hostKey) {
            state.slot.innerHTML = hostKeyHtml();
            return;
        }
        state.slot.innerHTML = state.open ? formHtml(state.editId !== null ? view().deviceById(state.editId) : null) : '';
    }

    // new device (no id) or edit of an existing one
    function open(id) {
        if (!ui().isAdmin()) return;
        const device = id === undefined || id === null ? null : view().deviceById(id);
        if (id !== undefined && id !== null && !device) return;
        state.editId = device ? Number(device.id) : null;
        state.auth = device && AUTH.includes(device.auth) ? device.auth : 'key';
        state.hostKey = null;
        state.open = true;
        render();
    }

    // forgets every typed value, secrets included
    function close() {
        state.open = false;
        state.editId = null;
        state.hostKey = null;
        if (state.slot) state.slot.innerHTML = '';
    }

    // shows the help and the secret field of the chosen login method, keeps what was typed
    function setAuth(value) {
        if (!AUTH.includes(value)) return;
        state.auth = value;
        const toggle = (sel, show) => {
            const el = field(sel);
            if (el) el.hidden = !show;
        };
        toggle('#nc-f-help-password', value === 'password');
        toggle('#nc-f-help-key', value === 'key');
        toggle('#nc-f-key-row', value === 'key');
    }

    function showError(text) {
        const box = field('#nc-form-error');
        if (!box) return;
        box.textContent = text;
        box.hidden = !text;
    }

    // the secret for the chosen method: '' when nothing was typed (never trimmed for a password)
    function readSecret() {
        if (state.auth === 'password') return readValue('password');
        return readValue('private_key').trim();
    }

    // the request body, or {error} with the first problem (nothing is sent then); never echoes a secret
    function collect() {
        const device = state.editId !== null ? view().deviceById(state.editId) : null;
        const name = readValue('name').trim();
        const address = readValue('address').trim();
        const username = readValue('username').trim();
        const port = Number(readValue('port').trim() || 22);
        const profile = readValue('profile');
        const assetText = readValue('asset_id').trim();
        const assetId = assetText === '' ? null : Number(assetText);
        if (!name) return { error: t('netconfig.form.required', { field: t('netconfig.form.name') }) };
        if (name.length > MAX_NAME) return { error: t('netconfig.form.too_long', { field: t('netconfig.form.name'), max: MAX_NAME }) };
        if (!ADDRESS.test(address)) return { error: t('netconfig.form.bad_address') };
        if (!Number.isInteger(port) || port < 1 || port > 65535) return { error: t('netconfig.form.bad_port') };
        if (!USERNAME.test(username)) return { error: t('netconfig.form.bad_username') };
        if (!Object.prototype.hasOwnProperty.call(Omnia.netconfig.labels.PROFILE, profile)) return { error: t('netconfig.form.bad_profile') };
        if (assetId !== null && (!Number.isSafeInteger(assetId) || assetId < 1)) return { error: t('netconfig.form.bad_asset') };
        const secret = readSecret();
        // a secret is needed unless one of this kind is saved, or the device trusts Omnia's own key
        const saved = !!(device && device.has_secret && device.auth === state.auth);
        if (!secret && !saved && (state.auth === 'password' || !publicKey())) {
            return { error: t('netconfig.form.required', { field: t(state.auth === 'password' ? 'netconfig.form.password' : 'netconfig.form.private_key') }) };
        }
        const body = {
            name, address, port, username, auth: state.auth, profile,
            legacy_algorithms: readChecked('legacy_algorithms'), enabled: readChecked('enabled'), asset_id: assetId
        };
        if (secret) body.secret = secret;
        return { body };
    }

    function savedId(data, fallback) {
        const d = data && typeof data === 'object' ? (data.device && typeof data.device === 'object' ? data.device : data) : {};
        const id = Number(d.id);
        return Number.isSafeInteger(id) && id > 0 ? { id, hostKeyAccepted: d.host_key_accepted === true } : { id: fallback, hostKeyAccepted: false };
    }

    async function save() {
        if (!ui().isAdmin() || state.saving || !state.open) return;
        const result = collect();
        if (result.error) {
            showError(result.error);
            return;
        }
        showError('');
        state.saving = true;
        const editing = state.editId !== null;
        try {
            const res = editing
                ? await Omnia.api.put(`/api/netconfig/devices/${Number(state.editId)}`, result.body, { withStatus: true })
                : await Omnia.api.post(`/api/netconfig/devices`, result.body, { withStatus: true });
            if (res.ok) {
                const saved = savedId(res.data, editing ? Number(state.editId) : null);
                close();
                await view().reload();
                const device = saved.id ? view().deviceById(saved.id) : null;
                const needsKey = device ? device.host_key_accepted === false : (!editing && saved.id && !saved.hostKeyAccepted);
                ui().toast(t(editing ? 'netconfig.toast.saved' : 'netconfig.toast.added'), 'success');
                if (needsKey) await checkHostKey(saved.id);
            } else if (res.status !== 403) {
                showError(ui().refusalText(res.data, t('netconfig.toast.failed')));
            }
        } catch (e) {
            console.debug('Network config device not saved', e);
            showError(t('netconfig.toast.failed'));
        } finally {
            state.saving = false;
        }
    }

    // ---------- SSH host key ----------

    function hostKeyHtml() {
        const hk = state.hostKey;
        const device = view().deviceById(hk.id) || {};
        const name = String(device.name || device.address || `#${Number(hk.id)}`);
        if (hk.loading) return `<div class="workspace-panel nc-form"><p class="vuln-muted">${esc(t('netconfig.hostkey.reading', { name }))}</p></div>`;
        if (hk.error) {
            return `<div class="workspace-panel nc-form">
                <h3>${esc(t('netconfig.hostkey.title', { name }))}</h3>
                <p class="vuln-banner vuln-banner-warn" role="alert">${esc(hk.error)}</p>
                <div class="nc-form-buttons">
                    <button type="button" class="btn primary" data-on-click="Omnia.netconfig.form.checkHostKey" data-args="${esc(JSON.stringify([Number(hk.id)]))}">${esc(t('netconfig.hostkey.retry'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.netconfig.form.close">${esc(t('netconfig.form.cancel'))}</button>
                </div></div>`;
        }
        return `<div class="workspace-panel nc-form nc-hostkey">
            <h3>${esc(t('netconfig.hostkey.title', { name }))}</h3>
            <p>${esc(t('netconfig.hostkey.intro', { address: String(device.address || '') }))}</p>
            <dl class="nc-hostkey-data">
                <dt>${esc(t('netconfig.hostkey.key_type'))}</dt><dd><code>${esc(hk.keyType)}</code></dd>
                <dt>${esc(t('netconfig.hostkey.fingerprint'))}</dt><dd><code class="nc-fingerprint">${esc(hk.fingerprint)}</code></dd>
            </dl>
            <p class="vuln-muted">${esc(t('netconfig.hostkey.how_cisco'))}</p>
            <p class="vuln-banner vuln-banner-warn" role="note">⚠️ ${esc(t('netconfig.hostkey.warning'))}</p>
            <label class="nc-check"><input type="checkbox" id="nc-f-hostkey_match"> ${esc(t('netconfig.hostkey.confirm_match'))}</label>
            <p id="nc-form-error" class="vuln-banner vuln-banner-warn" role="alert" hidden></p>
            <div class="nc-form-buttons">
                <button type="button" class="btn primary" data-on-click="Omnia.netconfig.form.acceptHostKey">${esc(t('netconfig.hostkey.accept'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.netconfig.form.close">${esc(t('netconfig.hostkey.not_now'))}</button>
            </div>
        </div>`;
    }

    // reads the device's host key (the server connects, it does not log in) and shows it for comparison
    async function checkHostKey(id) {
        const n = Number(id);
        if (!ui().isAdmin() || !Number.isSafeInteger(n) || n < 1) return;
        state.open = false;
        state.editId = null;
        state.hostKey = { id: n, loading: true };
        render();
        try {
            const res = await Omnia.api.post(`/api/netconfig/devices/${n}/hostkey/scan`, {}, { withStatus: true });
            const data = res && res.data && typeof res.data === 'object' ? res.data : {};
            if (res.ok && typeof data.fingerprint_sha256 === 'string' && data.fingerprint_sha256) {
                state.hostKey = { id: n, fingerprint: data.fingerprint_sha256, keyType: String(data.key_type || '') };
            } else if (res.status === 403) {
                state.hostKey = null;
            } else {
                state.hostKey = { id: n, error: ui().refusalText(data, t('netconfig.hostkey.scan_failed')) };
            }
        } catch (e) {
            console.debug('Network config host key not read', e);
            state.hostKey = { id: n, error: t('netconfig.hostkey.scan_failed') };
        }
        render();
    }

    async function acceptHostKey() {
        const hk = state.hostKey;
        if (!ui().isAdmin() || !hk || !hk.fingerprint) return;
        if (!readChecked('hostkey_match')) {
            showError(t('netconfig.hostkey.confirm_first'));
            return;
        }
        try {
            const res = await Omnia.api.post(`/api/netconfig/devices/${Number(hk.id)}/hostkey/accept`, { fingerprint_sha256: hk.fingerprint }, { withStatus: true });
            if (res.ok) {
                ui().toast(t('netconfig.toast.hostkey_accepted'), 'success');
                close();
                await view().reload();
            } else if (res.status !== 403) {
                showError(ui().refusalText(res.data, t('netconfig.hostkey.accept_failed')));
            }
        } catch (e) {
            console.debug('Network config host key not accepted', e);
            showError(t('netconfig.hostkey.accept_failed'));
        }
    }

    // the view gives its #nc-form-slot each time it renders: a new slot starts closed
    function mountInto(slot) {
        state.slot = slot || null;
        state.open = false;
        state.editId = null;
        state.hostKey = null;
        state.saving = false;
    }

    Omnia.netconfig = Omnia.netconfig || {};
    Omnia.netconfig.form = { open, close, save, setAuth, collect, checkHostKey, acceptHostKey, mountInto };
})(window);
