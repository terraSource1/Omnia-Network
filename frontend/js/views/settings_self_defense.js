// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → Autodifesa (session 19k, part D), Administrators only: one card per defence (login,
// integrity, strong passwords, request limit, traps) with its switches and numbers, then the banned
// addresses and locked accounts (settings_self_defense_lists.js) and the audit log
// (settings_self_defense_audit.js). Routes (Admin only, see settings_self_defense_labels.js):
//   GET/PUT /api/security/self-defense/<section>   the section's object; PUT answers the saved one
// A switch saves its section at once; numbers are saved with the card's Save button. A section whose
// route this server does not have (404) shows "not available" and the rest of the page still works.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const L = () => Omnia.selfDefense.labels;
    const esc = (value) => L().esc(value);
    // per section: null (loading), {data}, or {missing: true} / {failed: true}
    const state = { root: null, sections: {}, drafts: {}, busy: {} };

    // ---- rendering --------------------------------------------------------------------------------

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function helpHtml(field) {
        return field.help ? `<p class="sd-help">${esc(t(field.help))}</p>` : '';
    }

    function switchHtml(section, field, value, busy) {
        const on = value === true;
        return `
            <div class="sd-field sd-field-switch">
                <label class="sd-switch">
                    <input type="checkbox" role="switch" ${on ? 'checked' : ''} ${busy ? 'disabled' : ''}
                           data-on-change="Omnia.selfDefense.view.setSwitch" data-args="${args([section, field.key, '$checked'])}">
                    <strong>${esc(t(field.label))}</strong>
                </label>
                <span class="sd-state ${on ? 'sd-on' : 'sd-off'}">${esc(t(on ? 'self_defense.on' : 'self_defense.off'))}</span>
                ${helpHtml(field)}
            </div>`;
    }

    function numberHtml(section, field, value, busy) {
        const id = `sd-${section}-${field.key}`;
        return `
            <div class="sd-field sd-field-number">
                <label for="${esc(id)}">${esc(t(field.label))}</label>
                <input id="${esc(id)}" type="number" inputmode="numeric" min="${esc(field.min)}" max="${esc(field.max)}" step="1"
                       value="${esc(value)}" ${busy ? 'disabled' : ''}
                       data-on-change="Omnia.selfDefense.view.setNumber" data-args="${args([section, field.key, '$value'])}">
                ${helpHtml(field)}
            </div>`;
    }

    function listHtml(section, field, value, busy) {
        const id = `sd-${section}-${field.key}`;
        const lines = Array.isArray(value) ? value.join('\n') : '';
        return `
            <div class="sd-field sd-field-list">
                <label for="${esc(id)}">${esc(t(field.label))}</label>
                <textarea id="${esc(id)}" rows="3" spellcheck="false" autocomplete="off" ${busy ? 'disabled' : ''}
                          placeholder="192.0.2.0/24"
                          data-on-change="Omnia.selfDefense.view.setList" data-args="${args([section, field.key, '$value'])}">${esc(lines)}</textarea>
                ${helpHtml(field)}
            </div>`;
    }

    function fieldHtml(section, field, draft, busy) {
        const value = draft[field.key];
        if (field.kind === 'switch') return switchHtml(section, field, value, busy);
        if (field.kind === 'list') return listHtml(section, field, value, busy);
        return numberHtml(section, field, value, busy);
    }

    function cardBody(section) {
        const entry = state.sections[section];
        if (!entry) return `<p class="sd-hint">${esc(t('self_defense.loading'))}</p>`;
        if (entry.missing) return `<p class="sd-hint sd-missing">${esc(t('self_defense.not_available'))}</p>`;
        if (entry.failed) {
            return `<p class="sd-error" role="alert">${esc(t('self_defense.load_error'))}</p>
                <button type="button" class="btn" data-on-click="Omnia.selfDefense.view.reload">${esc(t('self_defense.retry'))}</button>`;
        }
        const draft = state.drafts[section] || {};
        const busy = !!state.busy[section];
        const fields = L().FIELDS[section].map(field => fieldHtml(section, field, draft, busy)).join('');
        const hasNumbers = L().FIELDS[section].some(field => field.kind !== 'switch');
        const extra = Omnia.selfDefense.lists ? Omnia.selfDefense.lists.sectionExtra(section, entry.data) : '';
        return `
            <div class="sd-fields">${fields}</div>
            ${hasNumbers ? `<div class="sd-actions">
                <button type="button" class="btn btn-primary" ${busy ? 'disabled' : ''}
                        data-on-click="Omnia.selfDefense.view.save" data-args="${args([section])}">${esc(t('self_defense.save'))}</button>
            </div>` : ''}
            ${extra}`;
    }

    function cardHtml(section) {
        const card = L().CARD[section];
        return `
            <div class="settings-card sd-card" id="sd-card-${esc(section)}" data-section="${esc(section)}">
                <div class="settings-card-header">
                    <div>
                        <h3><span>${esc(card.icon)}</span> ${esc(t(card.title))}</h3>
                        <p>${esc(t(card.intro))}</p>
                    </div>
                </div>
                ${cardBody(section)}
            </div>`;
    }

    function html() {
        const lists = Omnia.selfDefense.lists ? Omnia.selfDefense.lists.html() : '';
        const audit = Omnia.selfDefense.audit ? Omnia.selfDefense.audit.html() : '';
        const firewall = Omnia.selfDefense.firewall ? Omnia.selfDefense.firewall.html() : '';
        return `
            <div class="sd-page">
                <div class="settings-card sd-intro">
                    <div class="settings-card-header">
                        <div>
                            <h3><span>🛡️</span> ${esc(t('self_defense.title'))}</h3>
                            <p>${esc(t('self_defense.intro'))}</p>
                        </div>
                    </div>
                </div>
                ${L().SECTION_ORDER.map(cardHtml).join('')}
                ${firewall}
                ${lists}
                ${audit}
            </div>`;
    }

    function render() {
        if (state.root) state.root.innerHTML = html();
    }

    // ---- loading ----------------------------------------------------------------------------------

    function keep(section, data) {
        const previous = state.sections[section] && state.sections[section].data;
        const merged = { ...(previous || {}), ...(data && typeof data === 'object' ? data : {}) };
        state.sections[section] = { data: merged };
        state.drafts[section] = { ...merged };
    }

    async function loadSection(section) {
        try {
            const { ok, status, data } = await Omnia.api.get(L().ROUTES[section], { withStatus: true });
            if (ok) keep(section, data);
            else state.sections[section] = status === 404 ? { missing: true } : { failed: true };
        } catch (e) {
            state.sections[section] = { failed: true };
        }
    }

    async function reload() {
        await Promise.all(L().SECTION_ORDER.map(loadSection));
        render();
    }

    // ---- editing ----------------------------------------------------------------------------------

    function draftOf(section) {
        if (!state.drafts[section]) state.drafts[section] = {};
        return state.drafts[section];
    }

    function fieldOf(section, key) {
        return (L().FIELDS[section] || []).find(field => field.key === key);
    }

    function setNumber(section, key, value) {
        if (!fieldOf(section, key)) return;
        const text = String(value === null || value === undefined ? '' : value).trim();
        draftOf(section)[key] = /^\d+$/.test(text) ? Number(text) : text;
    }

    function setList(section, key, value) {
        if (!fieldOf(section, key)) return;
        draftOf(section)[key] = String(value || '').split(/[\s,;]+/).map(item => item.trim()).filter(Boolean);
    }

    // the body of a PUT: the section's own fields only (integrity's GET also carries its status)
    function bodyOf(section) {
        const draft = draftOf(section);
        const body = {};
        for (const field of L().FIELDS[section]) body[field.key] = draft[field.key];
        return body;
    }

    function firstInvalid(section, body) {
        return L().FIELDS[section].find(field => {
            const value = body[field.key];
            if (field.kind === 'switch') return typeof value !== 'boolean';
            if (field.kind === 'list') return !Array.isArray(value);
            return !Number.isInteger(value) || value < field.min || value > field.max;
        });
    }

    async function put(section, body) {
        if (state.busy[section]) return false;
        state.busy[section] = true;
        render();
        let saved = false;
        try {
            const { ok, data } = await Omnia.api.put(L().ROUTES[section], body, { withStatus: true });
            if (ok) {
                keep(section, data && typeof data === 'object' ? data : body);
                L().toast(t('self_defense.saved', { section: L().sectionName(section) }));
                saved = true;
            } else {
                L().toast(L().errorText(L().codeOf(data), data && data.reasons), 'error');
            }
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
        }
        state.busy[section] = false;
        if (!saved) state.drafts[section] = { ...((state.sections[section] && state.sections[section].data) || {}) };
        render();
        return saved;
    }

    async function save(section) {
        if (!L().FIELDS[section] || !state.sections[section] || !state.sections[section].data) return false;
        const body = bodyOf(section);
        const bad = firstInvalid(section, body);
        if (bad) {
            L().toast(t('self_defense.invalid_value', { field: t(bad.label), min: bad.min, max: bad.max }), 'error');
            return false;
        }
        return put(section, body);
    }

    // a switch saves its card at once, numbers included
    async function setSwitch(section, key, checked) {
        const field = fieldOf(section, key);
        if (!field || field.kind !== 'switch') return false;
        draftOf(section)[key] = checked === true || checked === 'true';
        const saved = await save(section);
        if (!saved && state.sections[section] && state.sections[section].data) {
            // refused before sending (a number out of range): the switch goes back to the saved value
            draftOf(section)[key] = state.sections[section].data[key];
            render();
        }
        return saved;
    }

    // ---- the Settings pane ------------------------------------------------------------------------

    function renderTab(ctx) {
        if (!L().isAdmin()) return '';
        const active = ctx && ctx.activeTab === 'selfdefense';
        return `<div id="settings-tab-selfdefense" class="settings-tab-pane ${active ? 'active' : ''}">
                <div id="self-defense-root" class="sd-root"></div>
            </div>`;
    }

    async function mount(root) {
        if (!root || !L().isAdmin()) return;
        Object.assign(state, { root, sections: {}, drafts: {}, busy: {} });
        render();
        const lists = Omnia.selfDefense.lists ? Omnia.selfDefense.lists.load() : Promise.resolve();
        const audit = Omnia.selfDefense.audit ? Omnia.selfDefense.audit.load() : Promise.resolve();
        const firewall = Omnia.selfDefense.firewall ? Omnia.selfDefense.firewall.load() : Promise.resolve();
        await Promise.all([reload(), lists, audit, firewall]);
        render();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderSettingsSelfDefenseTab = renderTab;
    Omnia.selfDefense = Omnia.selfDefense || {};
    Omnia.selfDefense.view = { mount, reload, render, save, setSwitch, setNumber, setList, html, state };
})(window);
