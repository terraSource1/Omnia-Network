// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield (session 14): shared helpers and label tables of the "agent-shield" view.
// Every value the server sends about an agent (names, tool names, targets, args, hosts, log lines,
// audit details) is controlled by a sandboxed agent or by whoever registered it: escape it always.
// The tables map the fixed ids of the contract (status, risk reasons, audit kinds, levels, flags,
// error codes) to locale keys; an id that is not listed is shown as it is, escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STATUS = {
        stopped: 'agent_shield.status.stopped',
        starting: 'agent_shield.status.starting',
        running: 'agent_shield.status.running',
        killed: 'agent_shield.status.killed',
        error: 'agent_shield.status.error'
    };
    const RISK = {
        low: 'agent_shield.risk.low',
        medium: 'agent_shield.risk.medium',
        high: 'agent_shield.risk.high',
        unknown: 'agent_shield.risk.unknown'
    };
    const RISK_REASON = {
        no_owner: 'agent_shield.risk_reason.no_owner',
        review_missing: 'agent_shield.risk_reason.review_missing',
        review_overdue: 'agent_shield.risk_reason.review_overdue',
        personal_data: 'agent_shield.risk_reason.personal_data',
        financial_data: 'agent_shield.risk_reason.financial_data',
        health_data: 'agent_shield.risk_reason.health_data',
        credentials_access: 'agent_shield.risk_reason.credentials_access',
        write_permissions: 'agent_shield.risk_reason.write_permissions',
        payments_permission: 'agent_shield.risk_reason.payments_permission',
        admin_permission: 'agent_shield.risk_reason.admin_permission',
        internet_access: 'agent_shield.risk_reason.internet_access',
        wildcard_egress: 'agent_shield.risk_reason.wildcard_egress',
        external_unmanaged: 'agent_shield.risk_reason.external_unmanaged',
        no_version: 'agent_shield.risk_reason.no_version'
    };
    const KIND = {
        managed: 'agent_shield.kind.managed',
        external: 'agent_shield.kind.external'
    };
    const INTEGRITY = {
        ok: 'agent_shield.integrity.ok',
        failed: 'agent_shield.integrity.failed',
        unknown: 'agent_shield.integrity.unknown'
    };
    const DATA_ACCESS = {
        none: 'agent_shield.data.none',
        internal: 'agent_shield.data.internal',
        personal: 'agent_shield.data.personal',
        financial: 'agent_shield.data.financial',
        health: 'agent_shield.data.health',
        credentials: 'agent_shield.data.credentials',
        source_code: 'agent_shield.data.source_code'
    };
    const PERMISSIONS = {
        read: 'agent_shield.perm.read',
        write: 'agent_shield.perm.write',
        execute: 'agent_shield.perm.execute',
        internet: 'agent_shield.perm.internet',
        email: 'agent_shield.perm.email',
        payments: 'agent_shield.perm.payments',
        admin: 'agent_shield.perm.admin'
    };
    const LEVEL = {
        off: 'agent_shield.level.off',
        suggest: 'agent_shield.level.suggest',
        confirm: 'agent_shield.level.confirm',
        auto: 'agent_shield.level.auto'
    };
    const LEVEL_HELP = {
        off: 'agent_shield.level_help.off',
        suggest: 'agent_shield.level_help.suggest',
        confirm: 'agent_shield.level_help.confirm',
        auto: 'agent_shield.level_help.auto'
    };
    const DECISION = {
        allow: 'agent_shield.decision.allow',
        deny: 'agent_shield.decision.deny',
        pending: 'agent_shield.decision.pending',
        suggested: 'agent_shield.decision.suggested',
        expired: 'agent_shield.decision.expired'
    };
    // injection rules of the guard (injection.rs)
    const FLAG = {
        ignore_instructions: 'agent_shield.flag.ignore_instructions',
        role_override: 'agent_shield.flag.role_override',
        prompt_leak: 'agent_shield.flag.prompt_leak',
        hidden_unicode: 'agent_shield.flag.hidden_unicode',
        exfil_url: 'agent_shield.flag.exfil_url',
        secret_like: 'agent_shield.flag.secret_like',
        encoded_payload: 'agent_shield.flag.encoded_payload'
    };
    const GUARD_REASON = {
        level_off: 'agent_shield.guard_reason.level_off',
        level_suggest: 'agent_shield.guard_reason.level_suggest',
        level_auto: 'agent_shield.guard_reason.level_auto',
        level_confirm: 'agent_shield.guard_reason.level_confirm',
        rate_limited: 'agent_shield.guard_reason.rate_limited',
        expired: 'agent_shield.guard_reason.expired',
        no_rule: 'agent_shield.guard_reason.no_rule',
        injection_suspected: 'agent_shield.guard_reason.injection_suspected',
        approved: 'agent_shield.guard_reason.approved',
        rejected: 'agent_shield.guard_reason.rejected'
    };
    const AUDIT_KIND = {
        agent_created: 'agent_shield.audit_kind.agent_created',
        agent_updated: 'agent_shield.audit_kind.agent_updated',
        agent_deleted: 'agent_shield.audit_kind.agent_deleted',
        version_uploaded: 'agent_shield.audit_kind.version_uploaded',
        version_activated: 'agent_shield.audit_kind.version_activated',
        versions_pruned: 'agent_shield.audit_kind.versions_pruned',
        integrity_ok: 'agent_shield.audit_kind.integrity_ok',
        integrity_failed: 'agent_shield.audit_kind.integrity_failed',
        run_started: 'agent_shield.audit_kind.run_started',
        run_stopped: 'agent_shield.audit_kind.run_stopped',
        run_killed: 'agent_shield.audit_kind.run_killed',
        kill_all: 'agent_shield.audit_kind.kill_all',
        agent_reenabled: 'agent_shield.audit_kind.agent_reenabled',
        limit_exceeded: 'agent_shield.audit_kind.limit_exceeded',
        sandbox_violation: 'agent_shield.audit_kind.sandbox_violation',
        egress_allowed: 'agent_shield.audit_kind.egress_allowed',
        egress_denied: 'agent_shield.audit_kind.egress_denied',
        upstream_call: 'agent_shield.audit_kind.upstream_call',
        guard_decision: 'agent_shield.audit_kind.guard_decision',
        guard_approved: 'agent_shield.audit_kind.guard_approved',
        guard_rejected: 'agent_shield.audit_kind.guard_rejected',
        policy_changed: 'agent_shield.audit_kind.policy_changed'
    };
    // why a run ended (shield_runs.stop_reason; `limit_exceeded:<limit>` is read by its first part)
    const STOP_REASON = {
        stopped: 'agent_shield.stop_reason.stopped',
        killed: 'agent_shield.stop_reason.killed',
        kill_switch: 'agent_shield.stop_reason.killed',
        sandbox_setup_failed: 'agent_shield.stop_reason.sandbox_setup_failed',
        kill_all: 'agent_shield.stop_reason.kill_all',
        exited: 'agent_shield.stop_reason.exited',
        server_restart: 'agent_shield.stop_reason.server_restart',
        integrity_failed: 'agent_shield.stop_reason.integrity_failed',
        limit_exceeded: 'agent_shield.stop_reason.limit_exceeded',
        sandbox_violation: 'agent_shield.stop_reason.sandbox_violation',
        max_runtime: 'agent_shield.stop_reason.max_runtime'
    };
    // why this host cannot run the sandbox (GET host-support reasons[])
    const HOST_REASON = {
        os_unsupported: 'agent_shield.host_reason.not_linux',
        not_linux: 'agent_shield.host_reason.not_linux',
        helper_missing: 'agent_shield.host_reason.helper_missing',
        landlock_unavailable: 'agent_shield.host_reason.landlock_unavailable',
        landlock_abi_too_old: 'agent_shield.host_reason.landlock_abi_too_old',
        seccomp_unavailable: 'agent_shield.host_reason.seccomp_unavailable',
        systemd_scope_unavailable: 'agent_shield.host_reason.systemd_scope_unavailable'
    };
    // `{ "detail": "<code>" }` of the /api/agent-shield routes; several codes share one text
    const ERROR = {
        already_running: 'agent_shield.error.already_running',
        agent_killed: 'agent_shield.error.agent_killed',
        agent_running: 'agent_shield.error.agent_running',
        not_running: 'agent_shield.error.not_running',
        no_version: 'agent_shield.error.no_version',
        host_unsupported: 'agent_shield.error.host_unsupported',
        too_many_runs: 'agent_shield.error.too_many_runs',
        not_found: 'agent_shield.error.not_found',
        agent_not_found: 'agent_shield.error.not_found',
        version_not_found: 'agent_shield.error.not_found',
        run_not_found: 'agent_shield.error.not_found',
        request_not_found: 'agent_shield.error.not_found',
        name_taken: 'agent_shield.error.name_taken',
        name_required: 'agent_shield.error.name_required',
        invalid_name: 'agent_shield.error.invalid_name',
        invalid_kind: 'agent_shield.error.invalid_kind',
        kind_locked: 'agent_shield.error.kind_locked',
        invalid_entry_command: 'agent_shield.error.invalid_entry_command',
        bad_entry_command: 'agent_shield.error.invalid_entry_command',
        invalid_limits: 'agent_shield.error.invalid_limits',
        invalid_mem_limit: 'agent_shield.error.invalid_limits',
        invalid_nproc_limit: 'agent_shield.error.invalid_limits',
        invalid_max_runtime: 'agent_shield.error.invalid_limits',
        invalid_list: 'agent_shield.error.invalid_list',
        invalid_data_access: 'agent_shield.error.invalid_data_access',
        invalid_permissions: 'agent_shield.error.invalid_permissions',
        invalid_review_due: 'agent_shield.error.invalid_review_due',
        field_too_long: 'agent_shield.error.invalid_input',
        invalid_json: 'agent_shield.error.invalid_input',
        invalid_query: 'agent_shield.error.invalid_input',
        invalid_text: 'agent_shield.error.invalid_input',
        invalid_internal: 'agent_shield.error.invalid_input',
        invalid_status: 'agent_shield.error.invalid_input',
        invalid_agent_id: 'agent_shield.error.invalid_input',
        not_managed: 'agent_shield.error.not_managed',
        archive_missing: 'agent_shield.error.archive_missing',
        archive_too_large: 'agent_shield.error.archive_too_large',
        archive_too_big_uncompressed: 'agent_shield.error.archive_too_large',
        archive_invalid: 'agent_shield.error.archive_invalid',
        archive_corrupt: 'agent_shield.error.archive_invalid',
        archive_size_mismatch: 'agent_shield.error.archive_invalid',
        archive_encrypted: 'agent_shield.error.archive_encrypted',
        archive_not_zip: 'agent_shield.error.archive_invalid',
        archive_empty: 'agent_shield.error.archive_invalid',
        archive_multiple: 'agent_shield.error.archive_invalid',
        archive_absolute_path: 'agent_shield.error.archive_unsafe_path',
        archive_bad_path: 'agent_shield.error.archive_unsafe_path',
        archive_path_traversal: 'agent_shield.error.archive_unsafe_path',
        archive_path_too_long: 'agent_shield.error.archive_unsafe_path',
        archive_duplicate_path: 'agent_shield.error.archive_unsafe_path',
        archive_symlink: 'agent_shield.error.archive_unsafe_path',
        archive_special_file: 'agent_shield.error.archive_unsafe_path',
        archive_too_many_entries: 'agent_shield.error.archive_too_many_entries',
        archive_bomb_ratio: 'agent_shield.error.archive_bomb',
        upload_failed: 'agent_shield.error.upload_failed',
        integrity_failed: 'agent_shield.error.integrity_failed',
        manifest_signature_invalid: 'agent_shield.error.integrity_failed',
        vault_content_mismatch: 'agent_shield.error.integrity_failed',
        manifest_hash_mismatch: 'agent_shield.error.integrity_failed',
        manifest_invalid: 'agent_shield.error.integrity_failed',
        vault_blob_missing: 'agent_shield.error.integrity_failed',
        vault_decrypt_failed: 'agent_shield.error.integrity_failed',
        vault_busy: 'agent_shield.error.server_busy',
        signing_key_unavailable: 'agent_shield.error.server_error',
        vault_write_failed: 'agent_shield.error.server_error',
        database_error: 'agent_shield.error.server_error',
        start_failed: 'agent_shield.error.server_error',
        vault_read_failed: 'agent_shield.error.server_error',
        dest_missing: 'agent_shield.error.server_error',
        dest_not_empty: 'agent_shield.error.server_error',
        internal_error: 'agent_shield.error.server_error',
        invalid_host: 'agent_shield.error.invalid_host',
        invalid_port: 'agent_shield.error.invalid_port',
        internal_required: 'agent_shield.error.internal_required',
        egress_host_refused: 'agent_shield.error.egress_host_refused',
        invalid_url: 'agent_shield.error.invalid_url',
        https_required: 'agent_shield.error.https_required',
        invalid_header: 'agent_shield.error.invalid_header',
        invalid_header_name: 'agent_shield.error.invalid_header',
        secret_missing: 'agent_shield.error.secret_missing',
        invalid_secret: 'agent_shield.error.invalid_secret',
        invalid_pattern: 'agent_shield.error.invalid_pattern',
        invalid_tool_pattern: 'agent_shield.error.invalid_pattern',
        invalid_level: 'agent_shield.error.invalid_level',
        already_decided: 'agent_shield.error.already_decided',
        request_not_pending: 'agent_shield.error.already_decided',
        request_expired: 'agent_shield.error.request_expired',
        duplicate: 'agent_shield.error.duplicate',
        egress_exists: 'agent_shield.error.duplicate',
        upstream_exists: 'agent_shield.error.duplicate',
        too_many_entries: 'agent_shield.error.too_many_entries'
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // seconds since the epoch or RFC 3339 text; '' when missing
    function when(value) {
        if (value === null || value === undefined || value === '') return '';
        const n = Number(value);
        const date = Number.isFinite(n) ? new Date(n * 1000) : new Date(String(value));
        if (Number.isNaN(date.getTime()) || date.getTime() <= 0) return '';
        return date.toLocaleString(window.currentLang || undefined);
    }

    // a list answer: a bare array or {<key>: [...]} / {items: [...]}
    function listOf(data, key) {
        if (Array.isArray(data)) return data;
        if (data && Array.isArray(data[key])) return data[key];
        if (data && Array.isArray(data.items)) return data.items;
        return [];
    }

    // a comma list or an array → array of trimmed ids
    function ids(value) {
        const list = Array.isArray(value) ? value : String(value || '').split(',');
        return list.map(x => String(x).trim()).filter(Boolean);
    }

    // the label of a fixed id; an id the table does not know is shown as it is
    function label(table, id) {
        const key = table[String(id || '')];
        return key ? t(key) : String(id || '');
    }

    // the text for a refused request: the translated code, or the generic text plus the code
    function errorText(err, fallbackKey) {
        const code = err && (err.code || err.detail);
        const key = typeof code === 'string' ? ERROR[code] : null;
        if (key) return t(key);
        const base = t(fallbackKey || 'agent_shield.error.generic');
        return typeof code === 'string' && /^[a-z0-9_]{1,64}$/.test(code) ? `${base} (${code})` : base;
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'info', 4500);
    }

    async function confirmDanger(titleKey, message, confirmKey) {
        if (typeof window.showConfirmDialog !== 'function') return false;
        return window.showConfirmDialog({ title: t(titleKey), message, confirmText: t(confirmKey), variant: 'danger' });
    }

    function badge(text, css, hint) {
        const title = hint ? ` title="${esc(hint)}"` : '';
        return `<span class="as-badge ${esc(css)}"${title}>${esc(text)}</span>`;
    }

    function statusBadge(agent) {
        const status = String((agent && agent.status) || 'stopped');
        return badge(label(STATUS, status), `as-st-${STATUS[status] ? status : 'unknown'}`);
    }

    function riskBadge(agent) {
        const risk = String((agent && agent.risk) || 'unknown');
        return badge(label(RISK, risk), `as-risk-${RISK[risk] ? risk : 'unknown'}`);
    }

    function integrityBadge(agent) {
        const value = String((agent && agent.integrity) || 'unknown');
        return badge(label(INTEGRITY, value), `as-int-${INTEGRITY[value] ? value : 'unknown'}`);
    }

    function reasonsList(agent) {
        const reasons = ids(agent && agent.risk_reasons);
        if (!reasons.length) return '';
        return `<ul class="as-reasons">${reasons.map(r => `<li>${esc(label(RISK_REASON, r))}</li>`).join('')}</ul>`;
    }

    function flagsList(value) {
        const flags = ids(value);
        return flags.map(f => badge(label(FLAG, f), 'as-flag')).join(' ');
    }

    // a value shown in a table cell, cut so a long string from an agent cannot flood the page
    function cut(value, max) {
        const text = typeof value === 'string' ? value : JSON.stringify(value === undefined ? null : value);
        const limit = Number(max) || 200;
        return text && text.length > limit ? `${text.slice(0, limit)}…` : (text || '');
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.labels = {
        STATUS, RISK, RISK_REASON, KIND, INTEGRITY, DATA_ACCESS, PERMISSIONS, LEVEL, LEVEL_HELP,
        DECISION, FLAG, GUARD_REASON, AUDIT_KIND, STOP_REASON, HOST_REASON, ERROR
    };
    Omnia.agentShield.ui = {
        esc, when, listOf, ids, label, errorText, toast, confirmDanger, badge,
        statusBadge, riskBadge, integrityBadge, reasonsList, flagsList, cut
    };
})(window);
