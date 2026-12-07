// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud: the "Add account" / "Edit account" form of the Cloud view (session 16b, Admin only),
// shown above the accounts list (cloud_accounts.js gives it #cloud-form-slot through mountInto).
// One form per provider, built on the exact keys of the contract:
//   aws     credentials {access_key_id, secret_access_key}  config {regions: []} (empty = every enabled region)
//   azure   credentials {client_secret}                     config {tenant_id, client_id, subscription_ids: []}
//   gcp     credentials {service_account_json}              config {project_ids: []}
//   hetzner credentials {token}                             config {}
// POST /api/cloud/accounts {provider, name, config, credentials} (the server tests the key before saving;
// a refusal is {"detail": "<CollectError code>"}), PUT /api/cloud/accounts/:id {name, config[, credentials]}.
// Secret fields are text inputs with class="omnia-secret" (never password inputs: no browser may save them),
// never prefilled; when editing, all key fields empty = keep the saved key. Each form shows the short
// guide to a read-only key and the warning never to give write permissions.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MAX_NAME = 100;
    const MAX_ITEMS = 50;
    const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const DOMAIN = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
    const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
    const AWS_KEY_ID = /^[A-Z0-9]{16,128}$/;
    const GCP_PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;

    // provider -> credentials fields, config fields, guide steps (all literal locale keys)
    const FORMS = {
        aws: {
            credentials: [
                { key: 'access_key_id', label: 'cloud.form.aws.access_key_id', secret: false, check: v => AWS_KEY_ID.test(v) },
                { key: 'secret_access_key', label: 'cloud.form.aws.secret_access_key', secret: true }
            ],
            config: [
                { key: 'regions', label: 'cloud.form.aws.regions', help: 'cloud.form.aws.regions_help', list: true, required: false, check: v => AWS_REGION.test(v) }
            ],
            guide: ['cloud.guide.aws.step1', 'cloud.guide.aws.step2', 'cloud.guide.aws.step3', 'cloud.guide.aws.step4']
        },
        azure: {
            credentials: [
                { key: 'client_secret', label: 'cloud.form.azure.client_secret', secret: true }
            ],
            config: [
                { key: 'tenant_id', label: 'cloud.form.azure.tenant_id', required: true, check: v => GUID.test(v) || DOMAIN.test(v) },
                { key: 'client_id', label: 'cloud.form.azure.client_id', required: true, check: v => GUID.test(v) },
                { key: 'subscription_ids', label: 'cloud.form.azure.subscription_ids', help: 'cloud.form.azure.subscription_ids_help', list: true, required: true, check: v => GUID.test(v) }
            ],
            guide: ['cloud.guide.azure.step1', 'cloud.guide.azure.step2', 'cloud.guide.azure.step3', 'cloud.guide.azure.step4']
        },
        gcp: {
            credentials: [
                { key: 'service_account_json', label: 'cloud.form.gcp.service_account_json', secret: true, multiline: true, check: v => serviceAccountOk(v) }
            ],
            config: [
                { key: 'project_ids', label: 'cloud.form.gcp.project_ids', help: 'cloud.form.gcp.project_ids_help', list: true, required: true, check: v => GCP_PROJECT.test(v) }
            ],
            guide: ['cloud.guide.gcp.step1', 'cloud.guide.gcp.step2', 'cloud.guide.gcp.step3', 'cloud.guide.gcp.step4']
        },
        hetzner: {
            credentials: [
                { key: 'token', label: 'cloud.form.hetzner.token', secret: true }
            ],
            config: [],
            guide: ['cloud.guide.hetzner.step1', 'cloud.guide.hetzner.step2', 'cloud.guide.hetzner.step3']
        }
    };

    const state = { slot: null, provider: null, editId: null, saving: false };

    const ui = () => Omnia.cloud.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.cloud.view;
    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);

    // a Google service-account key file, checked without ever showing its content
    function serviceAccountOk(text) {
        let parsed = null;
        try { parsed = JSON.parse(text); } catch (e) { return false; }
        return !!parsed && typeof parsed === 'object' && parsed.type === 'service_account'
            && typeof parsed.client_email === 'string' && typeof parsed.private_key === 'string';
    }

    // one value per line, comma or space; empty entries dropped, duplicates removed
    function splitList(text) {
        const out = [];
        String(text || '').split(/[\s,;]+/).map(v => v.trim()).filter(Boolean).forEach(v => {
            if (!out.includes(v)) out.push(v);
        });
        return out;
    }

    function slotEl() {
        return state.slot;
    }

    function field(sel) {
        const slot = slotEl();
        return slot ? slot.querySelector(sel) : null;
    }

    function secretInput(f) {
        const placeholder = state.editId !== null ? ` placeholder="${esc(t('cloud.form.keep_secret'))}"` : '';
        if (f.multiline) {
            return `<textarea id="cloud-f-${esc(f.key)}" class="omnia-secret cloud-secret-area" autocomplete="off" spellcheck="false" rows="6"${placeholder}></textarea>`;
        }
        return `<input type="text" id="cloud-f-${esc(f.key)}" class="omnia-secret" autocomplete="off" spellcheck="false"${placeholder}>`;
    }

    function credentialRow(f) {
        const input = f.secret
            ? secretInput(f)
            : `<input type="text" id="cloud-f-${esc(f.key)}" autocomplete="off" spellcheck="false"${state.editId !== null ? ` placeholder="${esc(t('cloud.form.keep_secret'))}"` : ''}>`;
        return `<label class="cloud-field" for="cloud-f-${esc(f.key)}"><span>${esc(t(f.label))}</span>${input}</label>`;
    }

    function configRow(f, config) {
        const value = config && has(config, f.key) ? config[f.key] : (f.list ? [] : '');
        const help = f.help ? `<small class="vuln-muted">${esc(t(f.help))}</small>` : '';
        const input = f.list
            ? `<textarea id="cloud-f-${esc(f.key)}" rows="3" autocomplete="off" spellcheck="false">${esc((Array.isArray(value) ? value : []).join('\n'))}</textarea>`
            : `<input type="text" id="cloud-f-${esc(f.key)}" autocomplete="off" spellcheck="false" value="${esc(value)}">`;
        return `<label class="cloud-field" for="cloud-f-${esc(f.key)}"><span>${esc(t(f.label))}</span>${input}${help}</label>`;
    }

    function guideBox(form) {
        const steps = form.guide.map(k => `<li>${esc(t(k))}</li>`).join('');
        return `<div class="cloud-guide">
            <h4>${esc(t('cloud.guide.title'))}</h4>
            <ol>${steps}</ol>
            <p class="vuln-banner vuln-banner-warn" role="note">⚠️ ${esc(t('cloud.form.never_write'))}</p>
        </div>`;
    }

    function providerChoice() {
        const buttons = Object.keys(FORMS).map(p => `<button type="button" class="btn cloud-provider-pick" data-on-click="Omnia.cloud.form.pick" data-args="${esc(JSON.stringify([p]))}">${esc(t(Omnia.cloud.labels.PROVIDER[p]))}</button>`).join('');
        return `<div class="workspace-panel cloud-form">
            <h3>${esc(t('cloud.form.choose_provider'))}</h3>
            <div class="cloud-provider-list">${buttons}</div>
            <div class="cloud-form-buttons"><button type="button" class="btn" data-on-click="Omnia.cloud.form.close">${esc(t('cloud.form.cancel'))}</button></div>
        </div>`;
    }

    function formHtml(account) {
        const form = FORMS[state.provider];
        const config = account && account.config && typeof account.config === 'object' ? account.config : {};
        const title = account ? t('cloud.form.edit_title', { name: String(account.name || '') }) : t('cloud.form.add_title', { provider: t(Omnia.cloud.labels.PROVIDER[state.provider]) });
        const keyNote = account ? `<p class="vuln-muted">${esc(t('cloud.form.keep_secret_help'))}</p>` : '';
        return `<div class="workspace-panel cloud-form" data-provider="${esc(state.provider)}">
            <h3>${esc(title)}</h3>
            <div class="cloud-form-grid">
                <div class="cloud-form-fields">
                    <label class="cloud-field" for="cloud-f-name"><span>${esc(t('cloud.form.name'))}</span>
                        <input type="text" id="cloud-f-name" maxlength="${MAX_NAME}" autocomplete="off" value="${esc(account ? account.name || '' : '')}"></label>
                    ${form.config.map(f => configRow(f, config)).join('')}
                    <h4>${esc(t('cloud.form.key_title'))}</h4>
                    ${keyNote}
                    ${form.credentials.map(credentialRow).join('')}
                </div>
                ${guideBox(form)}
            </div>
            <p id="cloud-form-error" class="vuln-banner vuln-banner-warn" role="alert" hidden></p>
            <div class="cloud-form-buttons">
                <button type="button" class="btn primary" ${state.saving ? 'disabled' : ''} data-on-click="Omnia.cloud.form.save">${esc(t(account ? 'cloud.form.save' : 'cloud.form.add_and_test'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.cloud.form.close">${esc(t('cloud.form.cancel'))}</button>
            </div>
        </div>`;
    }

    function render() {
        const slot = slotEl();
        if (!slot) return;
        if (!state.provider) {
            slot.innerHTML = providerChoice();
            return;
        }
        slot.innerHTML = formHtml(state.editId !== null ? view().accountById(state.editId) : null);
    }

    // new account (no id: provider choice first) or edit of an existing one
    function open(id) {
        if (!ui().isAdmin()) return;
        const account = id === undefined || id === null ? null : view().accountById(id);
        state.editId = account ? Number(account.id) : null;
        state.provider = account && has(FORMS, account.provider) ? account.provider : null;
        if (id !== undefined && id !== null && !state.provider) return;
        render();
    }

    function pick(provider) {
        if (!has(FORMS, provider)) return;
        state.provider = provider;
        state.editId = null;
        render();
    }

    // forgets every typed value, secrets included
    function close() {
        state.provider = null;
        state.editId = null;
        const slot = slotEl();
        if (slot) slot.innerHTML = '';
    }

    function showError(text) {
        const box = field('#cloud-form-error');
        if (!box) return;
        box.textContent = text;
        box.hidden = !text;
    }

    function readValue(key) {
        const el = field(`#cloud-f-${key}`);
        return el ? String(el.value || '').trim() : '';
    }

    function readConfig(form) {
        const config = {};
        for (const f of form.config) {
            const label = t(f.label);
            if (f.list) {
                const items = splitList(readValue(f.key));
                if (f.required && !items.length) return { error: t('cloud.form.required', { field: label }) };
                if (items.length > MAX_ITEMS) return { error: t('cloud.form.too_many', { field: label, max: MAX_ITEMS }) };
                const bad = items.find(v => f.check && !f.check(v));
                if (bad !== undefined) return { error: t('cloud.form.invalid_value', { field: label, value: bad }) };
                config[f.key] = items;
            } else {
                const value = readValue(f.key);
                if (f.required && !value) return { error: t('cloud.form.required', { field: label }) };
                if (value && f.check && !f.check(value)) return { error: t('cloud.form.invalid_value', { field: label, value }) };
                config[f.key] = value;
            }
        }
        return { config };
    }

    // {credentials} when every key field is filled, {} when all are empty while editing (= keep)
    function readCredentials(form) {
        const values = form.credentials.map(f => [f, f.multiline ? String((field(`#cloud-f-${f.key}`) || {}).value || '').trim() : readValue(f.key)]);
        const filled = values.filter(([, v]) => v);
        if (!filled.length && state.editId !== null) return {};
        if (filled.length !== values.length) {
            return { error: state.editId !== null ? t('cloud.form.key_all_or_none') : t('cloud.form.required', { field: t(values.find(([, v]) => !v)[0].label) }) };
        }
        // never echo a secret in an error: only the field name
        const bad = values.find(([f, v]) => f.check && !f.check(v));
        if (bad) return { error: bad[0].key === 'service_account_json' ? t('cloud.form.gcp_json_invalid') : t('cloud.form.invalid_key', { field: t(bad[0].label) }) };
        const credentials = {};
        values.forEach(([f, v]) => { credentials[f.key] = v; });
        return { credentials };
    }

    // the request body, or {error} with the first problem (nothing is sent then)
    function collect() {
        const form = FORMS[state.provider];
        if (!form) return { error: t('cloud.form.choose_provider') };
        const name = readValue('name');
        if (!name) return { error: t('cloud.form.required', { field: t('cloud.form.name') }) };
        if (name.length > MAX_NAME) return { error: t('cloud.form.too_long', { field: t('cloud.form.name'), max: MAX_NAME }) };
        const cfg = readConfig(form);
        if (cfg.error) return cfg;
        const key = readCredentials(form);
        if (key.error) return key;
        const body = state.editId === null ? { provider: state.provider, name, config: cfg.config } : { name, config: cfg.config };
        if (key.credentials) body.credentials = key.credentials;
        return { body };
    }

    async function save() {
        if (!ui().isAdmin() || state.saving || !state.provider) return;
        const result = collect();
        if (result.error) {
            showError(result.error);
            return;
        }
        showError('');
        state.saving = true;
        try {
            const res = state.editId === null
                ? await Omnia.api.post('/api/cloud/accounts', result.body, { withStatus: true })
                : await Omnia.api.put(`/api/cloud/accounts/${Number(state.editId)}`, result.body, { withStatus: true });
            if (res.ok) {
                ui().toast(t(state.editId === null ? 'cloud.toast.added' : 'cloud.toast.saved'), 'success');
                close();
                await view().reload();
            } else if (res.status !== 403) {
                showError(ui().refusalText(res.data, t('cloud.toast.failed')));
            }
        } catch (e) {
            console.debug('Cloud account not saved', e);
            showError(t('cloud.toast.failed'));
        } finally {
            state.saving = false;
        }
    }

    // the accounts tab gives its #cloud-form-slot each time it renders: a new slot starts closed
    function mountInto(slot) {
        state.slot = slot || null;
        state.provider = null;
        state.editId = null;
        state.saving = false;
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.form = { open, pick, close, save, collect, mountInto, splitList, serviceAccountOk, FORMS };
})(window);
