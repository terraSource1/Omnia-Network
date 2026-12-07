// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → Autodifesa (session 19k, part D): the routes, the fields of each section and the texts
// of the server's codes, shared by settings_self_defense.js (the cards), settings_self_defense_lists.js
// (bans, locked accounts, integrity) and settings_self_defense_audit.js (the audit log).
// Keys are literal (self_defense.*) so the unused-key check finds them. Every server value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // GET/PUT routes of the five sections (parts A, B, C and D of session 19k)
    const ROUTES = {
        login: '/api/security/self-defense/login',
        integrity: '/api/security/self-defense/integrity',
        passwords: '/api/security/self-defense/passwords',
        rate_limit: '/api/security/self-defense/rate-limit',
        traps: '/api/security/self-defense/traps'
    };
    const SECTION_ORDER = ['login', 'integrity', 'passwords', 'rate_limit', 'traps'];

    // kind: switch | number | list (CIDRs, one per line); min/max as the server checks them
    const FIELDS = {
        login: [
            { key: 'ban_enabled', kind: 'switch', label: 'self_defense.login.ban_enabled', help: 'self_defense.login.ban_help' },
            { key: 'ban_after_failures', kind: 'number', min: 1, max: 1000, label: 'self_defense.login.ban_after_failures' },
            { key: 'ban_window_minutes', kind: 'number', min: 1, max: 10080, label: 'self_defense.login.ban_window_minutes' },
            { key: 'ban_minutes', kind: 'number', min: 1, max: 525600, label: 'self_defense.login.ban_minutes' },
            { key: 'trusted_networks', kind: 'list', label: 'self_defense.login.trusted_networks', help: 'self_defense.login.trusted_networks_help' },
            { key: 'new_ip_alert_enabled', kind: 'switch', label: 'self_defense.login.new_ip_alert_enabled', help: 'self_defense.login.new_ip_alert_help' }
        ],
        integrity: [
            { key: 'enabled', kind: 'switch', label: 'self_defense.integrity.enabled', help: 'self_defense.integrity.help' },
            { key: 'interval_minutes', kind: 'number', min: 5, max: 1440, label: 'self_defense.integrity.interval_minutes' }
        ],
        passwords: [
            { key: 'enabled', kind: 'switch', label: 'self_defense.passwords.enabled', help: 'self_defense.passwords.help' },
            { key: 'min_length', kind: 'number', min: 8, max: 64, label: 'self_defense.passwords.min_length' },
            { key: 'min_classes', kind: 'number', min: 1, max: 4, label: 'self_defense.passwords.min_classes', help: 'self_defense.passwords.min_classes_help' },
            { key: 'block_common', kind: 'switch', label: 'self_defense.passwords.block_common' },
            { key: 'block_username', kind: 'switch', label: 'self_defense.passwords.block_username' }
        ],
        rate_limit: [
            { key: 'enabled', kind: 'switch', label: 'self_defense.rate_limit.enabled', help: 'self_defense.rate_limit.help' },
            { key: 'per_minute', kind: 'number', min: 60, max: 100000, label: 'self_defense.rate_limit.per_minute' }
        ],
        traps: [
            { key: 'waf_enabled', kind: 'switch', label: 'self_defense.traps.waf_enabled', help: 'self_defense.traps.waf_help' },
            { key: 'canary_block_enabled', kind: 'switch', label: 'self_defense.traps.canary_block_enabled', help: 'self_defense.traps.canary_block_help' },
            { key: 'decoy_ports_enabled', kind: 'switch', label: 'self_defense.traps.decoy_ports_enabled', help: 'self_defense.traps.decoy_ports_help' }
        ]
    };

    const CARD = {
        login: { icon: '🔐', title: 'self_defense.login.title', intro: 'self_defense.login.intro' },
        integrity: { icon: '🧬', title: 'self_defense.integrity.title', intro: 'self_defense.integrity.intro' },
        passwords: { icon: '🔑', title: 'self_defense.passwords.title', intro: 'self_defense.passwords.intro' },
        rate_limit: { icon: '🚦', title: 'self_defense.rate_limit.title', intro: 'self_defense.rate_limit.intro' },
        traps: { icon: '🪤', title: 'self_defense.traps.title', intro: 'self_defense.traps.intro' }
    };

    // refusal codes of the self-defence routes and of the paths they guard (login, password fields)
    const ERROR_KEYS = {
        invalid_request: 'self_defense.error.invalid_request',
        weak_password: 'self_defense.error.weak_password',
        rate_limited: 'self_defense.error.rate_limited',
        account_locked: 'self_defense.error.account_locked',
        ip_banned: 'self_defense.error.ip_banned',
        not_found: 'self_defense.error.not_found',
        already_locked: 'self_defense.error.already_locked',
        storage_failed: 'self_defense.error.storage_failed',
        not_available: 'self_defense.error.not_available'
    };
    // reasons of a weak_password refusal (password_policy.rs)
    const REASON_KEYS = {
        too_short: 'self_defense.weak_reason.too_short',
        few_classes: 'self_defense.weak_reason.few_classes',
        common: 'self_defense.weak_reason.common',
        contains_username: 'self_defense.weak_reason.contains_username',
        too_long: 'self_defense.weak_reason.too_long'
    };
    // events of the audit chain (audit_chain.rs); settings_changed:<section> is read below
    const EVENT_KEYS = {
        login_ok: 'self_defense.event.login_ok',
        login_failed: 'self_defense.event.login_failed',
        ip_banned: 'self_defense.event.ip_banned',
        ip_unbanned: 'self_defense.event.ip_unbanned',
        account_locked: 'self_defense.event.account_locked',
        account_unlocked: 'self_defense.event.account_unlocked',
        new_ip_login: 'self_defense.event.new_ip_login',
        settings_changed: 'self_defense.event.settings_changed',
        password_changed: 'self_defense.event.password_changed',
        user_created: 'self_defense.event.user_created',
        user_changed: 'self_defense.event.user_changed',
        user_deleted: 'self_defense.event.user_deleted',
        backup_created: 'self_defense.event.backup_created',
        backup_failed: 'self_defense.event.backup_failed',
        backup_settings_changed: 'self_defense.event.backup_settings_changed',
        backup_restored: 'self_defense.event.backup_restored',
        integrity_changed: 'self_defense.event.integrity_changed',
        integrity_accepted: 'self_defense.event.integrity_accepted',
        // personal data (session 20a, Settings → Privacy and the agent installs)
        privacy_retention_changed: 'self_defense.event.privacy_retention_changed',
        personal_data_exported: 'self_defense.event.personal_data_exported',
        personal_data_erased: 'self_defense.event.personal_data_erased',
        employee_monitoring_notice_confirmed: 'self_defense.event.employee_monitoring_notice_confirmed',
        // "Server on the internet" (session 20a-net A): WireGuard tunnel keys created, tunnel removed
        server_tunnel_created: 'self_defense.event.server_tunnel_created',
        server_tunnel_deleted: 'self_defense.event.server_tunnel_deleted',
        // a remote server node and its history removed from the Server area (session 20b-srv B)
        server_node_deleted: 'self_defense.event.server_node_deleted',
        // endpoint agents, backups downloaded, refused passwords, quarantine lifted (session 4h, V2-6)
        endpoint_agent_uninstall_requested: 'self_defense.event.endpoint_agent_uninstall_requested',
        endpoint_agent_uninstall_cancelled: 'self_defense.event.endpoint_agent_uninstall_cancelled',
        endpoint_agent_uninstalled: 'self_defense.event.endpoint_agent_uninstalled',
        endpoint_agent_replaced: 'self_defense.event.endpoint_agent_replaced',
        endpoint_agent_token_renewal: 'self_defense.event.endpoint_agent_token_renewal',
        endpoint_agent_config_agent: 'self_defense.event.endpoint_agent_config_agent',
        endpoint_agent_config_global: 'self_defense.event.endpoint_agent_config_global',
        agent_update_requested: 'self_defense.event.agent_update_requested',
        backup_downloaded: 'self_defense.event.backup_downloaded',
        password_change_failed: 'self_defense.event.password_change_failed',
        reauth_failed: 'self_defense.event.reauth_failed',
        admin_change_auth_failed: 'self_defense.event.admin_change_auth_failed',
        device_unblocked: 'self_defense.event.device_unblocked'
    };
    // the filter lists each section's settings change too
    const FILTER_EVENTS = Object.keys(EVENT_KEYS).filter(e => e !== 'settings_changed')
        .concat(SECTION_ORDER.map(section => 'settings_changed:' + section));

    const has = (map, key) => Object.prototype.hasOwnProperty.call(map, key);

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success');
    }

    // seconds since 1970, milliseconds or an ISO text
    function formatTime(value) {
        if (value === null || value === undefined || value === '') return '';
        let date;
        if (typeof value === 'number') date = new Date(value < 1e12 ? value * 1000 : value);
        else date = new Date(String(value));
        if (isNaN(date.getTime())) return String(value);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    function errorText(code, reasons) {
        if (code === 'weak_password' && Array.isArray(reasons) && reasons.length) {
            const list = reasons.map(r => (has(REASON_KEYS, r) ? t(REASON_KEYS[r]) : String(r))).join(', ');
            return t('self_defense.error.weak_password_reasons', { reasons: list });
        }
        return has(ERROR_KEYS, code) ? t(ERROR_KEYS[code]) : t('self_defense.error.generic');
    }

    function sectionName(section) {
        return has(CARD, section) ? t(CARD[section].title) : String(section || '');
    }

    function eventText(event) {
        const raw = String(event || '');
        if (raw.startsWith('settings_changed:')) {
            const section = raw.slice('settings_changed:'.length).replace(/-/g, '_');
            return t('self_defense.event.settings_changed_section', { section: sectionName(section) });
        }
        return has(EVENT_KEYS, raw) ? t(EVENT_KEYS[raw]) : raw;
    }

    // the answer of a refused request: {detail|code|error, reasons?}
    function codeOf(data) {
        if (!data || typeof data !== 'object') return '';
        return String(data.code || data.error || data.detail || '');
    }

    Omnia.selfDefense = Omnia.selfDefense || {};
    Omnia.selfDefense.labels = {
        ROUTES, SECTION_ORDER, FIELDS, CARD, FILTER_EVENTS,
        esc, isAdmin, toast, formatTime, errorText, eventText, sectionName, codeOf
    };
})(window);
