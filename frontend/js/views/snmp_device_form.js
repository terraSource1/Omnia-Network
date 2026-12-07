// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Monitoraggio Avanzato: the SNMP device form (Admin), inside the "SNMP" view (snmp_view.js).
// POST /api/snmp/devices creates, PUT /api/snmp/devices/:id changes. Communities and v3 passwords
// are write-only: the server only says whether one is set, an empty field keeps the stored one.
// Secret fields are type="text" class="omnia-secret" (no browser may save them). Values coming
// from the server are put into the inputs through `.value`, never through HTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.snmp = Omnia.snmp || {};

    const esc = (value) => escapeHTML(value == null ? '' : String(value));
    const SECRET = 'class="omnia-secret" autocomplete="off" spellcheck="false"';
    const form = { id: null, saving: false };

    function field(id) {
        return document.getElementById('snmp-form-' + id);
    }

    function templateOptions() {
        const templates = (Omnia.snmp.state.templates || []).filter(tpl => !tpl.addon);
        const options = templates.map(tpl => `<option value="${esc(tpl.id)}">${esc(Omnia.snmp.templateLabel(tpl.id))}</option>`).join('');
        return `<option value="">${esc(t('snmp.template.auto'))}</option>${options}`;
    }

    function secretHint(set) {
        return set ? `<small class="snmp-muted">${esc(t('snmp.form.secret_kept'))}</small>` : '';
    }

    function formHtml(device) {
        const editing = !!device;
        const community = editing && device.community && device.community.set;
        const authSet = editing && device.v3_auth_password && device.v3_auth_password.set;
        const privSet = editing && device.v3_priv_password && device.v3_priv_password.set;
        return `
            <form class="glass-panel snmp-form" data-on-submit="Omnia.snmp.saveForm" data-prevent="1" autocomplete="off">
                <h3>${esc(editing ? t('snmp.form.edit_title') : t('snmp.form.add_title'))}</h3>
                <p class="snmp-muted">${esc(t('snmp.form.read_only_note'))}</p>
                <div class="snmp-grid">
                    <label><span>${esc(t('snmp.form.name'))}</span><input type="text" id="snmp-form-name" maxlength="64" required autocomplete="off"></label>
                    <label><span>${esc(t('snmp.form.ip'))}</span><input type="text" id="snmp-form-ip" maxlength="45" required autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('snmp.form.port'))}</span><input type="number" id="snmp-form-port" min="1" max="65535"></label>
                    <label><span>${esc(t('snmp.form.version'))}</span>
                        <select id="snmp-form-version" data-on-change="Omnia.snmp.formVersionChanged">
                            <option value="v2c">SNMP v2c</option>
                            <option value="v3">SNMP v3 (authPriv)</option>
                        </select>
                    </label>
                    <label><span>${esc(t('snmp.form.template'))}</span><select id="snmp-form-template">${templateOptions()}</select></label>
                </div>
                <div class="snmp-grid" id="snmp-form-v2c">
                    <label><span>${esc(t('snmp.form.community'))}</span><input type="text" ${SECRET} id="snmp-form-community" maxlength="64">${secretHint(community)}</label>
                </div>
                <div class="snmp-grid" id="snmp-form-v3">
                    <label><span>${esc(t('snmp.form.v3_user'))}</span><input type="text" id="snmp-form-v3_user" maxlength="32" autocomplete="off" spellcheck="false"></label>
                    <label><span>${esc(t('snmp.form.v3_auth_proto'))}</span>
                        <select id="snmp-form-v3_auth_proto"><option value="sha">SHA-1 (HMAC-96)</option><option value="sha256">SHA-256 (HMAC-192)</option></select>
                    </label>
                    <label><span>${esc(t('snmp.form.v3_auth_password'))}</span><input type="text" ${SECRET} id="snmp-form-v3_auth_password" maxlength="64">${secretHint(authSet)}</label>
                    <label><span>${esc(t('snmp.form.v3_priv_password'))}</span><input type="text" ${SECRET} id="snmp-form-v3_priv_password" maxlength="64">${secretHint(privSet)}</label>
                    <p class="snmp-muted">${esc(t('snmp.form.v3_note'))}</p>
                </div>
                <div class="snmp-checks">
                    <label><input type="checkbox" id="snmp-form-mac_table"> ${esc(t('snmp.form.mac_table'))}</label>
                    <label><input type="checkbox" id="snmp-form-enabled"> ${esc(t('snmp.form.enabled'))}</label>
                </div>
                <div class="snmp-actions">
                    <button type="submit" class="btn primary" id="snmp-form-save">${esc(t('snmp.form.save'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.snmp.closeForm">${esc(t('snmp.form.cancel'))}</button>
                </div>
            </form>`;
    }

    function showVersion() {
        const v3 = field('version').value === 'v3';
        field('v2c').hidden = v3;
        field('v3').hidden = !v3;
    }
    Omnia.snmp.formVersionChanged = showVersion;

    Omnia.snmp.openForm = function(id) {
        if (!Omnia.snmp.isAdmin()) return;
        const slot = document.getElementById('snmp-form-slot');
        if (!slot) return;
        const device = id == null ? null : (Omnia.snmp.state.devices || []).find(d => d.id === id);
        form.id = device ? device.id : null;
        slot.innerHTML = formHtml(device);
        field('name').value = device ? device.name : '';
        field('ip').value = device ? device.ip : '';
        field('port').value = device ? device.port : 161;
        field('version').value = device ? device.version : 'v2c';
        field('template').value = device && device.template_override ? device.template_override : '';
        field('v3_user').value = device ? device.v3_user || '' : '';
        field('v3_auth_proto').value = device && device.v3_auth_proto === 'sha256' ? 'sha256' : 'sha';
        field('mac_table').checked = device ? device.mac_table !== false : true;
        field('enabled').checked = device ? device.enabled !== false : true;
        showVersion();
        field('name').focus();
    };

    Omnia.snmp.closeForm = function() {
        form.id = null;
        const slot = document.getElementById('snmp-form-slot');
        if (slot) slot.innerHTML = '';
    };

    function payload() {
        const version = field('version').value;
        const body = {
            name: field('name').value.trim(),
            ip: field('ip').value.trim(),
            port: Number(field('port').value) || 161,
            version,
            template_override: field('template').value || null,
            mac_table: field('mac_table').checked,
            enabled: field('enabled').checked
        };
        if (version === 'v2c') {
            body.community = field('community').value;
        } else {
            body.v3_user = field('v3_user').value.trim();
            body.v3_auth_proto = field('v3_auth_proto').value;
            body.v3_priv_proto = 'aes128';
            body.v3_auth_password = field('v3_auth_password').value;
            body.v3_priv_password = field('v3_priv_password').value;
        }
        return body;
    }

    Omnia.snmp.saveForm = async function() {
        if (form.saving) return;
        form.saving = true;
        const button = field('save');
        if (button) button.disabled = true;
        try {
            const body = payload();
            if (form.id == null) {
                await Omnia.api.post('/api/snmp/devices', body);
            } else {
                await Omnia.api.put(`/api/snmp/devices/${Number(form.id)}`, body);
            }
            Omnia.snmp.toast(t('snmp.form.saved'), 'success');
            Omnia.snmp.closeForm();
            await Omnia.snmp.loadDevices();
        } catch (err) {
            Omnia.snmp.toast(Omnia.snmp.errorText(err), 'error');
            if (button) button.disabled = false;
        }
        form.saving = false;
    };
})();
