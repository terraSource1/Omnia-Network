// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Technical card of an inventory device (session 20y E): the requests, the labels and the field
// markup shared by views/asset_profile_card.js.
//  - GET /api/asset-types: per device kind its fields { key, type, options, group, auto }; the
//    server sends no label: a field, kind and group is named by asset_profile.field.<key>,
//    asset_profile.kind.<kind>, asset_profile.group.<group> (the key itself when the build has no
//    text for it, so a field added on the server still shows).
//  - GET/PUT /api/asset-profiles/:id and POST /api/asset-profiles/:id/autofill: the card itself.
//  - The lifecycle badges come from warranty_end and end_of_support (YYYY-MM-DD).
// Values come from SNMP, scans and users (device-controlled strings): everything is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const GROUP_ORDER = ['identity', 'network', 'location', 'lifecycle', 'specific'];
    const SOURCE_KEYS = { snmp: 'asset_profile.source.snmp', scan: 'asset_profile.source.scan', manual: 'asset_profile.source.manual' };
    const WARRANTY_SOON_DAYS = 90;
    const SUPPORT_SOON_DAYS = 180;
    const DAY_MS = 86400000;
    const LIFECYCLE_KEYS = {
        warranty_expired: 'asset_profile.lifecycle.warranty_expired',
        warranty_expiring: 'asset_profile.lifecycle.warranty_expiring',
        warranty_valid: 'asset_profile.lifecycle.warranty_valid',
        support_reached: 'asset_profile.lifecycle.support_reached',
        support_near: 'asset_profile.lifecycle.support_near'
    };

    let typesCache = null;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function fieldLabel(key) {
        return tOpt('asset_profile.field.' + key) || String(key);
    }

    function kindLabel(kind) {
        return tOpt('asset_profile.kind.' + kind) || String(kind);
    }

    function groupLabel(group) {
        return tOpt('asset_profile.group.' + group) || String(group);
    }

    /// A saved value as the text an input shows ('' for none).
    function shown(value) {
        return value === null || value === undefined ? '' : String(value);
    }

    // ---- requests -----------------------------------------------------------------------------------
    /// The kinds and their fields, read once per page load: [{ kind, fields: [...] }] or null.
    async function loadTypes() {
        if (typesCache) return typesCache;
        const res = await Omnia.api.get('/api/asset-types', { withStatus: true });
        if (!res || !res.ok || !Array.isArray(res.data)) return null;
        typesCache = res.data.filter(k => k && typeof k.kind === 'string' && Array.isArray(k.fields));
        return typesCache;
    }

    function profilePath(assetId) {
        return `/api/asset-profiles/${encodeURIComponent(assetId)}`;
    }

    function loadProfile(assetId) {
        return Omnia.api.get(profilePath(assetId), { withStatus: true });
    }

    function saveProfile(assetId, kind, values) {
        return Omnia.api.put(profilePath(assetId), { kind, values }, { withStatus: true });
    }

    function autofill(assetId) {
        return Omnia.api.post(`/api/asset-profiles/${encodeURIComponent(assetId)}/autofill`, {}, { withStatus: true });
    }

    // ---- fields -------------------------------------------------------------------------------------
    /// The fields of `kind` in their groups, in the fixed group order (unknown groups last).
    function groupsOf(types, kind) {
        const entry = (types || []).find(k => k.kind === kind);
        if (!entry) return [];
        const groups = new Map();
        for (const field of entry.fields) {
            if (!field || typeof field.key !== 'string') continue;
            const group = typeof field.group === 'string' ? field.group : 'specific';
            if (!groups.has(group)) groups.set(group, []);
            groups.get(group).push(field);
        }
        const rank = g => (GROUP_ORDER.includes(g) ? GROUP_ORDER.indexOf(g) : GROUP_ORDER.length);
        return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0])).map(([group, fields]) => ({ group, fields }));
    }

    function fieldsOf(types, kind) {
        return groupsOf(types, kind).flatMap(g => g.fields);
    }

    function sourceBadge(source) {
        const key = SOURCE_KEYS[source];
        if (!key) return '';
        return `<span class="apc-src apc-src-${esc(source)}">${esc(t(key))}</span>`;
    }

    /// The text of a select value: asset_profile.option.<value>, else the value itself.
    function optionLabel(value) {
        return tOpt('asset_profile.option.' + value) || String(value);
    }

    function selectOptions(field, value) {
        const options = Array.isArray(field.options) ? field.options.map(String) : [];
        const kept = value && !options.includes(value) ? `<option value="${esc(value)}" selected>${esc(value)}</option>` : '';
        return `<option value=""${value ? '' : ' selected'}>—</option>${kept}${options.map(o =>
            `<option value="${esc(o)}"${o === value ? ' selected' : ''}>${esc(optionLabel(o))}</option>`).join('')}`;
    }

    /// The limits the server sends: min / max on ints, max_length on texts ('' when absent).
    function limits(field) {
        const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null);
        if (field.type === 'int') {
            return (num(field.min) !== null ? ` min="${Number(field.min)}"` : '') + (num(field.max) !== null ? ` max="${Number(field.max)}"` : '');
        }
        const max = num(field.max_length);
        return max !== null && max > 0 ? ` maxlength="${Math.floor(max)}"` : '';
    }

    /// The input of one field, by its type; `id` is `apc-f-<key>`.
    function inputHtml(field, value) {
        const id = 'apc-f-' + field.key;
        const common = `id="${esc(id)}" name="${esc(field.key)}" class="apc-input"${limits(field)}`;
        switch (field.type) {
            case 'textarea':
                return `<textarea ${common} rows="3">${esc(value)}</textarea>`;
            case 'select':
                return `<select ${common}>${selectOptions(field, value)}</select>`;
            case 'int':
                return `<input type="number" step="1" inputmode="numeric" ${common} value="${esc(value)}">`;
            case 'date':
                return `<input type="date" ${common} value="${esc(value)}">`;
            case 'ip':
                return `<input type="text" ${common} value="${esc(value)}" spellcheck="false" autocomplete="off" data-kind="ip">`;
            default:
                return `<input type="text" ${common} value="${esc(value)}" autocomplete="off">`;
        }
    }

    /// The typed text of a field turned into the value sent: null for an empty field, a number for
    /// an int; { error } when an int field holds something else.
    function parseValue(field, text) {
        const value = String(text === null || text === undefined ? '' : text).trim();
        if (!value) return null;
        if (field.type === 'int') return /^-?\d+$/.test(value) ? Number(value) : { error: true };
        return value;
    }

    // ---- lifecycle ----------------------------------------------------------------------------------
    function dayNumber(text) {
        const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(text || '').trim());
        if (!m) return null;
        const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
        return Number.isFinite(ms) ? Math.round(ms / DAY_MS) : null;
    }

    function todayNumber(now) {
        const d = now || new Date();
        return Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / DAY_MS);
    }

    /// The lifecycle states of saved values: [{ code, level, date }], level bad | warn | ok.
    function lifecycle(values, now) {
        const today = todayNumber(now);
        const out = [];
        const warranty = dayNumber(values && values.warranty_end);
        if (warranty !== null) {
            const left = warranty - today;
            if (left < 0) out.push({ code: 'warranty_expired', level: 'bad', date: values.warranty_end });
            else if (left <= WARRANTY_SOON_DAYS) out.push({ code: 'warranty_expiring', level: 'warn', date: values.warranty_end });
            else out.push({ code: 'warranty_valid', level: 'ok', date: values.warranty_end });
        }
        const support = dayNumber(values && values.end_of_support);
        if (support !== null) {
            const left = support - today;
            if (left <= 0) out.push({ code: 'support_reached', level: 'bad', date: values.end_of_support });
            else if (left <= SUPPORT_SOON_DAYS) out.push({ code: 'support_near', level: 'warn', date: values.end_of_support });
        }
        return out;
    }

    function dateText(iso) {
        const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso || ''));
        if (!m) return String(iso || '');
        try {
            return new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).toLocaleDateString(window.currentLang || undefined);
        } catch (e) {
            return String(iso);
        }
    }

    function lifecycleBadges(values, now) {
        return lifecycle(values, now).map(item => `<span class="apc-life apc-life-${esc(item.level)}" data-life="${esc(item.code)}">${
            esc(t(LIFECYCLE_KEYS[item.code], { date: dateText(item.date) }))}</span>`).join('');
    }

    // ---- server refusals and SNMP read errors -------------------------------------------------------
    const ERROR_KEYS = {
        invalid_body: 'asset_profile.error.invalid_body', unknown_kind: 'asset_profile.error.unknown_kind',
        unknown_field: 'asset_profile.error.unknown_field', invalid_value: 'asset_profile.error.invalid_value'
    };
    const REASON_KEYS = {
        not_text: 'asset_profile.reason.not_text', too_long: 'asset_profile.reason.too_long', not_an_int: 'asset_profile.reason.not_an_int',
        out_of_range: 'asset_profile.reason.out_of_range', not_a_date: 'asset_profile.reason.not_a_date', not_an_ip: 'asset_profile.reason.not_an_ip',
        not_an_option: 'asset_profile.reason.not_an_option'
    };
    const SNMP_ERROR_KEYS = {
        disabled: 'asset_profile.snmp_error.disabled', device_disabled: 'asset_profile.snmp_error.device_disabled',
        credentials_error: 'asset_profile.snmp_error.credentials_error', bad_address: 'asset_profile.snmp_error.bad_address',
        timeout: 'asset_profile.snmp_error.timeout', auth_error: 'asset_profile.snmp_error.auth_error',
        decode_error: 'asset_profile.snmp_error.decode_error', agent_error: 'asset_profile.snmp_error.agent_error',
        network_error: 'asset_profile.snmp_error.network_error'
    };

    /// The text of a 400 `{ detail, code, field?, reason? }`: translated from code, field and reason;
    /// else the server's detail; null when the body says nothing usable.
    function refusalText(body) {
        if (!body || typeof body !== 'object') return null;
        const key = ERROR_KEYS[body.code];
        if (key) {
            const field = typeof body.field === 'string' && body.field ? fieldLabel(body.field) : '—';
            const reason = REASON_KEYS[body.reason] ? ' ' + t(REASON_KEYS[body.reason]) : '';
            return t(key, { field }) + reason;
        }
        if (!body.detail) return null;
        if (typeof window.serverText === 'function') return window.serverText(body.detail, null);
        return typeof body.detail === 'string' ? body.detail : null;
    }

    /// Why SNMP could not be read during a fill (a short translated reason).
    function snmpErrorText(code) {
        return t(SNMP_ERROR_KEYS[code] || 'asset_profile.snmp_error.unknown');
    }

    // ---- lifecycle marker of the inventory list -----------------------------------------------------
    // asset id -> { warranty_end, end_of_support }, read with ONE request per list load
    // (GET /api/asset-profiles/lifecycle); empty when the request fails: no marker, no error.
    let lifecycleIndex = new Map();
    const MARKER_KEYS = {
        warranty_expired: 'asset_profile.marker.warranty_expired',
        warranty_expiring: 'asset_profile.marker.warranty_expiring',
        support_reached: 'asset_profile.marker.support_reached',
        support_near: 'asset_profile.marker.support_near'
    };

    async function loadLifecycle() {
        let rows = null;
        try {
            const res = await Omnia.api.get('/api/asset-profiles/lifecycle', { withStatus: true });
            rows = res && res.ok && Array.isArray(res.data) ? res.data : null;
        } catch (e) {
            rows = null;
        }
        lifecycleIndex = new Map((rows || []).filter(r => r && r.asset_id !== undefined && r.asset_id !== null)
            .map(r => [String(r.asset_id), { warranty_end: r.warranty_end || null, end_of_support: r.end_of_support || null }]));
        return lifecycleIndex.size;
    }

    /// Keeps the list marker of a device in step after its card was saved.
    function rememberLifecycle(assetId, values) {
        if (assetId === null || assetId === undefined) return;
        const v = values || {};
        lifecycleIndex.set(String(assetId), { warranty_end: v.warranty_end || null, end_of_support: v.end_of_support || null });
    }

    /// The compact marker of an inventory row: only the warnings (expired / soon), '' otherwise.
    function rowMarker(assetId, now) {
        const entry = assetId === null || assetId === undefined ? null : lifecycleIndex.get(String(assetId));
        if (!entry) return '';
        return lifecycle(entry, now).filter(item => MARKER_KEYS[item.code]).map(item => `<span class="apc-life apc-life-${esc(item.level)} apc-mark"
            data-life="${esc(item.code)}" title="${esc(t(LIFECYCLE_KEYS[item.code], { date: dateText(item.date) }))}">${esc(t(MARKER_KEYS[item.code]))}</span>`).join('');
    }

    Omnia.assetProfile = Omnia.assetProfile || {};
    Omnia.assetProfile.fields = {
        GROUP_ORDER, SOURCE_KEYS, WARRANTY_SOON_DAYS, SUPPORT_SOON_DAYS,
        esc, shown, fieldLabel, kindLabel, groupLabel, optionLabel, loadTypes, loadProfile, saveProfile, autofill,
        groupsOf, fieldsOf, sourceBadge, inputHtml, parseValue, lifecycle, lifecycleBadges, dateText,
        loadLifecycle, rememberLifecycle, rowMarker, refusalText, snmpErrorText,
        resetCache: () => { typesCache = null; }
    };
})(window);
