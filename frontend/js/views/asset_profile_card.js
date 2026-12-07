// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// "Technical card" tab of an inventory device's window (session 20y E), in the style of NetBox /
// GLPI: the device kind (switch, router, firewall...), its fields in groups (identity, network,
// location, lifecycle, specific), next to each value where it came from (SNMP, scan, typed by
// hand), the warranty and end-of-support badges and "Fill from SNMP and scan".
//  - Read by whoever opens the device window; save and fill from Management level up, below that
//    the card is read only.
//  - The device is the inventory row `ID` (Asset_Hardware.ID) of GET /api/it-assets/devices.
//  - Typed values survive a kind change and a fill until saved; a fill never overwrites a value
//    typed and not saved yet.
// Requests, labels and field markup: views/asset_profile_fields.js. Every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const F = () => Omnia.assetProfile.fields;
    const PANE_ID = 'inv-dev-card';
    const state = {
        assetId: null, status: 'idle', types: null, profile: null, kind: '',
        draft: {}, filled: new Set(), snmpMissing: false, snmpError: '', error: '', busy: false
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function canWrite() {
        return typeof window.canDo === 'function' && window.canDo('management');
    }

    function fields() {
        return F().fieldsOf(state.types, state.kind);
    }

    // ---- state --------------------------------------------------------------------------------------
    /// Takes a profile from the server: its kind (else the suggested one) and its values as typed text.
    function apply(profile) {
        state.profile = {
            kind: profile.kind || null, suggested_kind: profile.suggested_kind || null,
            values: profile.values && typeof profile.values === 'object' ? profile.values : {},
            sources: profile.sources && typeof profile.sources === 'object' ? profile.sources : {},
            updated_at: profile.updated_at || null, updated_by: profile.updated_by || null
        };
        state.kind = state.profile.kind || state.profile.suggested_kind || '';
        state.draft = {};
        for (const [key, value] of Object.entries(state.profile.values)) state.draft[key] = F().shown(value);
    }

    /// Copies what the inputs hold into the draft (only the editable card has inputs).
    function readDraft() {
        if (!canWrite()) return;
        for (const field of fields()) {
            const el = document.getElementById('apc-f-' + field.key);
            if (el) state.draft[field.key] = String(el.value === undefined || el.value === null ? '' : el.value);
        }
    }

    /// The keys typed and not saved yet.
    function dirtyKeys() {
        const saved = state.profile ? state.profile.values : {};
        return Object.keys(state.draft).filter(key => state.draft[key] !== F().shown(saved[key]));
    }

    // ---- markup -------------------------------------------------------------------------------------
    function kindPicker() {
        const kinds = (state.types || []).map(k => k.kind);
        const suggested = state.profile && !state.profile.kind && state.profile.suggested_kind && state.kind === state.profile.suggested_kind
            ? `<span class="apc-hint" id="apc-suggested">${esc(t('asset_profile.suggested'))}</span>` : '';
        if (!canWrite()) {
            return `<p class="apc-kind"><span class="apc-kind-label">${esc(t('asset_profile.kind_label'))}</span>
                <strong id="apc-kind-value">${esc(state.kind ? F().kindLabel(state.kind) : t('asset_profile.kind_none'))}</strong>${suggested}</p>`;
        }
        const none = state.kind ? '' : `<option value="" selected>${esc(t('asset_profile.kind_choose'))}</option>`;
        return `<p class="apc-kind"><label class="apc-kind-label" for="apc-kind">${esc(t('asset_profile.kind_label'))}</label>
            <select id="apc-kind" class="panel-select" data-on-change="Omnia.assetProfile.card.changeKind" data-args='["$value"]'>${none}${kinds.map(k =>
                `<option value="${esc(k)}"${k === state.kind ? ' selected' : ''}>${esc(F().kindLabel(k))}</option>`).join('')}</select>${suggested}</p>`;
    }

    function badgeOf(key) {
        const saved = state.profile.values[key];
        return F().shown(saved) ? F().sourceBadge(state.profile.sources[key]) : '';
    }

    function autoMark(field) {
        return field.auto ? ` <span class="apc-auto" title="${esc(t('asset_profile.auto_hint'))}">${esc(t('asset_profile.auto'))}</span>` : '';
    }

    function editRow(field) {
        const lit = state.filled.has(field.key) ? ' apc-filled' : '';
        return `<div class="apc-field${lit}" id="apc-row-${esc(field.key)}">
            <label for="apc-f-${esc(field.key)}">${esc(F().fieldLabel(field.key))}${autoMark(field)}</label>
            <div class="apc-control">${F().inputHtml(field, state.draft[field.key] || '')}${badgeOf(field.key)}</div></div>`;
    }

    function readRow(field) {
        const raw = state.draft[field.key] || '';
        const value = raw && field.type === 'select' ? F().optionLabel(raw) : raw;
        return `<dt>${esc(F().fieldLabel(field.key))}</dt><dd id="apc-v-${esc(field.key)}">${value
            ? `<span class="apc-value">${esc(value)}</span>` : '<span class="mnt-muted">—</span>'}${badgeOf(field.key)}</dd>`;
    }

    function groupsHtml() {
        const groups = F().groupsOf(state.types, state.kind);
        if (!groups.length) return `<p class="mnt-muted" id="apc-no-fields">${esc(t('asset_profile.choose_kind_hint'))}</p>`;
        if (!canWrite()) {
            return groups.map(g => `<section class="apc-group"><h4>${esc(F().groupLabel(g.group))}</h4>
                <dl class="apc-dl">${g.fields.map(readRow).join('')}</dl></section>`).join('');
        }
        return groups.map(g => `<fieldset class="apc-group apc-group-${esc(g.group)}"><legend>${esc(F().groupLabel(g.group))}</legend>
            <div class="apc-grid">${g.fields.map(editRow).join('')}</div></fieldset>`).join('');
    }

    function snmpHint() {
        if (!state.snmpMissing && !state.snmpError) return '';
        const text = state.snmpMissing ? t('asset_profile.snmp_missing') : t('asset_profile.snmp_failed', { reason: F().snmpErrorText(state.snmpError) });
        return `<div class="apc-notice" id="apc-snmp-hint" role="status"><p>${esc(text)}</p>
            <button type="button" class="panel-btn" data-on-click="Omnia.assetProfile.card.openSnmp">${esc(t('asset_profile.open_snmp'))} ↗</button></div>`;
    }

    function updatedLine() {
        const p = state.profile;
        if (!p.updated_at) return '';
        const when = F().dateText(String(p.updated_at).slice(0, 10));
        const text = p.updated_by ? t('asset_profile.updated_by', { date: when, user: String(p.updated_by) }) : t('asset_profile.updated', { date: when });
        return `<p class="mnt-muted apc-updated">${esc(text)}</p>`;
    }

    function actions() {
        if (!canWrite()) return `<p class="mnt-muted" id="apc-read-only">${esc(t('asset_profile.read_only'))}</p>`;
        const busy = state.busy ? ' disabled' : '';
        return `<div class="apc-actions">
            <button type="button" class="panel-btn" id="apc-autofill" data-on-click="Omnia.assetProfile.card.autofill"${busy}>⟳ ${esc(t('asset_profile.autofill'))}</button>
            <button type="submit" class="panel-btn primary" id="apc-save"${busy}>${esc(t('asset_profile.save'))}</button></div>`;
    }

    function cardHtml() {
        if (state.status === 'loading') return `<p class="mnt-muted">${esc(t('asset_profile.loading'))}</p>`;
        if (state.status === 'no_id') return `<p class="mnt-muted" id="apc-no-id">${esc(t('asset_profile.no_id'))}</p>`;
        if (state.status !== 'ok') return `<p class="mnt-bad" role="alert" id="apc-load-error">${esc(t('asset_profile.error.load'))}</p>`;
        const error = state.error ? `<p class="mnt-bad" role="alert" id="apc-error">${esc(state.error)}</p>` : '';
        const life = F().lifecycleBadges(state.profile.values);
        const head = `<div class="apc-head">${kindPicker()}<div class="apc-lifecycle" id="apc-lifecycle">${life}</div></div>`;
        if (!canWrite()) return `<div class="apc" id="apc-card">${head}${groupsHtml()}${actions()}${updatedLine()}</div>`;
        return `<div class="apc" id="apc-card">${head}${snmpHint()}${error}
            <form id="apc-form" data-on-submit="Omnia.assetProfile.card.save" data-prevent="1">${groupsHtml()}${actions()}</form>${updatedLine()}</div>`;
    }

    function draw() {
        const pane = document.getElementById(PANE_ID);
        if (pane) pane.innerHTML = cardHtml();
    }

    // ---- actions ------------------------------------------------------------------------------------
    /// Opens the card of an inventory row (its `ID`) and draws it in the `inv-dev-card` pane.
    async function load(dev) {
        const id = dev && dev.ID !== undefined && dev.ID !== null && String(dev.ID).trim() !== '' ? String(dev.ID) : null;
        Object.assign(state, { assetId: id, profile: null, kind: '', draft: {}, filled: new Set(), snmpMissing: false, snmpError: '', error: '', busy: false });
        if (!id) {
            state.status = 'no_id';
            draw();
            return;
        }
        state.status = 'loading';
        draw();
        let types = null;
        let res = null;
        try {
            [types, res] = await Promise.all([F().loadTypes(), F().loadProfile(id)]);
        } catch (e) {
            res = null;
        }
        if (state.assetId !== id) return; // another device was opened meanwhile
        if (!types || !res || !res.ok || !res.data) {
            state.status = 'error';
        } else {
            state.types = types;
            apply(res.data);
            state.status = 'ok';
        }
        draw();
    }

    function changeKind(kind) {
        if (!canWrite()) return;
        readDraft();
        state.kind = String(kind || '');
        state.filled = new Set();
        draw();
    }

    function refusal(res, fallbackKey) {
        const text = res && res.status === 400 ? F().refusalText(res.data) : null;
        return text ? String(text) : t(fallbackKey);
    }

    /// The values sent: the fields of the chosen kind that hold something, or { bad } labels.
    function collect() {
        const values = {};
        const bad = [];
        for (const field of fields()) {
            const value = F().parseValue(field, state.draft[field.key]);
            if (value && typeof value === 'object') bad.push(F().fieldLabel(field.key));
            else if (value !== null) values[field.key] = value;
        }
        return { values, bad };
    }

    async function save() {
        if (!canWrite() || state.busy || !state.assetId || state.status !== 'ok') return;
        readDraft();
        const { values, bad } = collect();
        if (!state.kind) state.error = t('asset_profile.error.kind');
        else if (bad.length) state.error = t('asset_profile.error.int', { fields: bad.join(', ') });
        else state.error = '';
        if (state.error) return draw();
        const asked = state.assetId;
        state.busy = true;
        draw();
        let res = null;
        try {
            res = await F().saveProfile(asked, state.kind, values);
        } catch (e) {
            res = null;
        }
        state.busy = false;
        if (state.assetId !== asked) return;
        if (res && res.ok && res.data) {
            apply(res.data);
            state.filled = new Set();
            F().rememberLifecycle(asked, state.profile.values);
            if (typeof window.filterInventoryTable === 'function') window.filterInventoryTable(); // the list marker
            if (typeof window.showToast === 'function') window.showToast(t('asset_profile.saved'), 'success');
        } else {
            state.error = refusal(res, 'asset_profile.error.save');
        }
        draw();
    }

    /// Asks the server to fill the card from SNMP and the last scan, then lights the filled fields.
    async function autofill() {
        if (!canWrite() || state.busy || !state.assetId || state.status !== 'ok') return;
        readDraft();
        const asked = state.assetId;
        const typed = {};
        for (const key of dirtyKeys()) typed[key] = state.draft[key];
        const kind = state.kind;
        const chosen = state.profile.kind || kind !== state.profile.suggested_kind;
        state.busy = true;
        state.error = '';
        draw();
        let res = null;
        try {
            res = await F().autofill(asked);
        } catch (e) {
            res = null;
        }
        state.busy = false;
        if (state.assetId !== asked) return;
        if (!res || !res.ok || !res.data) {
            state.error = refusal(res, 'asset_profile.error.autofill');
            return draw();
        }
        apply(res.data);
        if (chosen && kind) state.kind = kind;
        Object.assign(state.draft, typed);
        const filled = (Array.isArray(res.data.filled) ? res.data.filled : []).map(String).filter(key => !(key in typed));
        state.filled = new Set(filled);
        state.snmpMissing = res.data.snmp === 'not_configured';
        state.snmpError = res.data.snmp === 'failed' ? String(res.data.snmp_error || 'unknown') : '';
        if (typeof window.showToast === 'function') {
            window.showToast(filled.length ? t('asset_profile.autofill_done', { count: filled.length }) : t('asset_profile.autofill_none'),
                filled.length ? 'success' : 'info');
        }
        draw();
    }

    /// The SNMP page, where the device is added to SNMP monitoring.
    function openSnmp() {
        if (typeof window.closeModal === 'function') window.closeModal();
        if (typeof window.loadView === 'function') return window.loadView('snmp', t('snmp.title'));
        return undefined;
    }

    Omnia.assetProfile = Omnia.assetProfile || {};
    Omnia.assetProfile.card = { state, PANE_ID, load, changeKind, save, autofill, openSnmp, canWrite };
})(window);
