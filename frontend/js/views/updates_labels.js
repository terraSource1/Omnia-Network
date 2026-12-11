// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): label tables and small helpers shared by the Settings → "Updates" tab
// (updates_view.js, updates_cards.js, updates_panels.js, updates_restart.js) and the topbar badge
// (updates_badge.js).
// Every fixed id the server sends (error code, state, manual reason, history kind/result, rules source)
// maps to a literal locale key here; an id this build does not know is shown as escaped text.
// Versions, release notes and dates come from a downloaded release: always escaped, never HTML.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // UpdateError::code() (backend/src/updates/mod.rs): the server texts, shared with the server messages
    const ERROR = {
        network: 'server_msg.updates.error.network',
        not_allowed_host: 'server_msg.updates.error.not_allowed_host',
        not_found: 'server_msg.updates.error.not_found',
        rate_limited: 'server_msg.updates.error.rate_limited',
        bad_answer: 'server_msg.updates.error.bad_answer',
        too_large: 'server_msg.updates.error.too_large',
        bad_signature: 'server_msg.updates.error.bad_signature',
        bad_checksum: 'server_msg.updates.error.bad_checksum',
        bad_manifest: 'server_msg.updates.error.bad_manifest',
        no_update: 'server_msg.updates.error.no_update',
        not_ready: 'server_msg.updates.error.not_ready',
        busy: 'server_msg.updates.error.busy',
        disk_full: 'server_msg.updates.error.disk_full',
        manual_update_needed: 'server_msg.updates.error.manual_update_needed',
        // refusals of the routes only (backend/src/updates/routes.rs)
        invalid_input: 'server_msg.updates.error.invalid_input',
        backup_failed: 'server_msg.updates.error.backup_failed',
        install_failed: 'server_msg.updates.error.install_failed',
        storage_error: 'server_msg.updates.error.storage_error',
        // refusals of the imports from a file (session 19g: /api/updates/import, rules/import, packs/import)
        not_newer: 'updates.import_error.not_newer',
        wrong_platform: 'updates.import_error.wrong_platform',
        bad_bundle: 'updates.import_error.bad_bundle',
        wrong_year: 'updates.import_error.wrong_year',
        bad_year: 'updates.import_error.bad_year',
        unknown_feed: 'updates.import_error.unknown_feed',
        bad_meta: 'updates.import_error.bad_meta',
        bad_format: 'updates.import_error.bad_format',
        upload_failed: 'updates.import_error.upload_failed',
        pack_entry_not_allowed: 'updates.import_error.pack_entry_not_allowed',
        bad_pack: 'updates.import_error.bad_pack',
        pack_entry_invalid: 'updates.import_error.pack_entry_invalid',
        pack_wrong_installation: 'updates.import_error.pack_wrong_installation',
        pack_decrypt_failed: 'updates.import_error.pack_decrypt_failed'
    };

    // why this installation cannot replace itself (apply.rs, status.manual_reason)
    const MANUAL = {
        docker: 'updates.manual.docker',
        windows_service: 'updates.manual.windows_service',
        not_writable: 'updates.manual.not_writable',
        no_service_manager: 'updates.manual.no_service_manager',
        system_package: 'updates.manual.system_package'
    };

    const CHANNEL = {
        stable: 'updates.channel.stable',
        beta: 'updates.channel.beta'
    };

    // update_history.kind and .result (backend/src/updates/db.rs)
    const KIND = {
        app: 'updates.kind.app',
        rules: 'updates.kind.rules',
        housekeeping: 'updates.kind.housekeeping'
    };
    const RESULT = {
        ok: 'updates.result.ok',
        failed: 'updates.result.failed',
        rolled_back: 'updates.result.rolled_back',
        verified: 'updates.result.verified',
        skipped: 'updates.result.skipped'
    };

    const RULES_SOURCE = {
        bundle: 'updates.rules.source.bundle',
        builtin: 'updates.rules.source.builtin'
    };

    // housekeeping report fields shown with a name (any other number is shown under its own key)
    const REPORT = {
        threats_deleted: 'updates.hk.report.threats_deleted',
        log_rows_deleted: 'updates.hk.report.log_rows_deleted',
        files_removed: 'updates.hk.report.files_removed',
        bytes_freed: 'updates.hk.report.bytes_freed',
        vacuum: 'updates.hk.report.vacuum',
        db_bytes_before: 'updates.hk.report.db_bytes_before',
        db_bytes_after: 'updates.hk.report.db_bytes_after'
    };

    const NOTE_LANGUAGES = ['it', 'de', 'en', 'fr', 'es'];

    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // A fixed id's text, or the id itself (escaped by the caller) when this build does not know it
    function label(table, id) {
        if (has(table, id)) return t(table[id]);
        return String(id === null || id === undefined ? '' : id);
    }

    // "ok" is what the server stores after a check that worked
    function errorText(code) {
        if (code === null || code === undefined || code === '' || code === 'ok') return '';
        if (has(ERROR, code)) return t(ERROR[code]);
        return t('updates.error.unknown', { code: String(code) });
    }

    // The text of a refused request: the UpdateError code in `detail`, else the server message, else generic
    function refusalText(data) {
        const body = data || {};
        if (typeof body.detail === 'string' && has(ERROR, body.detail)) return t(ERROR[body.detail]);
        if (body.msg && typeof window.serverText === 'function') {
            const text = window.serverText(body.msg, '');
            if (text) return text;
        }
        return t('updates.error.generic');
    }

    // Seconds since the epoch or an ISO date, in the user's language; any other text as it is
    function when(value) {
        if (value === null || value === undefined || value === '') return '';
        const n = Number(value);
        const date = Number.isFinite(n) && n > 0 ? new Date(n * 1000) : new Date(String(value));
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(window.currentLang || undefined);
    }

    function size(bytes) {
        const n = Number(bytes);
        if (!Number.isFinite(n) || n < 0) return '';
        if (n === 0) return '0 KB';
        if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024))} KB`;
        return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    }

    function lang() {
        const raw = String(window.currentLang || 'en').toLowerCase();
        return NOTE_LANGUAGES.find(l => raw.startsWith(l)) || 'en';
    }

    // The release notes in the user's language (English, then any language, as a fallback): plain text
    function notes(map) {
        if (!map || typeof map !== 'object') return '';
        const pick = [lang(), 'en', ...NOTE_LANGUAGES].find(l => typeof map[l] === 'string' && map[l].trim());
        return pick ? map[pick] : '';
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success', 5000);
    }

    // { ok, status, data } for every HTTP answer; an unreachable server rejects
    async function request(method, path, body) {
        const opts = { withStatus: true };
        const res = method === 'GET'
            ? await Omnia.api.get(path, opts)
            : await Omnia.api[method.toLowerCase()](path, body, opts);
        return { ok: !!(res && res.ok), status: res ? res.status : 0, data: (res && res.data) || {} };
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.labels = { ERROR, MANUAL, CHANNEL, KIND, RESULT, RULES_SOURCE, REPORT };
    Omnia.updates.ui = { esc, label, errorText, refusalText, when, size, notes, isAdmin, toast, request, has };
})(window);
