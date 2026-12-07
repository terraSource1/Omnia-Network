// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud (session 16b): label tables and small render helpers shared by the "Cloud" view
// (cloud_view.js), the accounts list and form (cloud_accounts.js, cloud_account_form.js), the inventory
// (cloud_inventory.js) and the findings (cloud_findings.js).
// Every fixed id the server sends (provider, kind, rule, severity, error code, status) maps to a literal
// locale key here; an id this build does not know is shown as escaped text, never as HTML.
// Every name, tag, id, region and rule detail comes from a cloud API and is attacker data: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // provider id -> locale key of its name (backend/src/cloud/mod.rs PROVIDERS)
    const PROVIDER = {
        aws: 'cloud.provider.aws',
        azure: 'cloud.provider.azure',
        gcp: 'cloud.provider.gcp',
        hetzner: 'cloud.provider.hetzner'
    };

    // resource kind -> locale key of its tab (backend/src/cloud/model.rs KINDS, same order)
    const KIND = {
        vm: 'cloud.kind.vm',
        public_ip: 'cloud.kind.public_ip',
        firewall: 'cloud.kind.firewall',
        disk: 'cloud.kind.disk',
        snapshot: 'cloud.kind.snapshot',
        database: 'cloud.kind.database',
        bucket: 'cloud.kind.bucket',
        key: 'cloud.kind.key',
        account: 'cloud.kind.account',
        audit_log: 'cloud.kind.audit_log'
    };

    // rule id -> [title, why it is dangerous, what to do] (backend/src/cloud/model.rs RULE_IDS)
    const RULE = {
        mgmt_port_open: ['cloud.rule.mgmt_port_open', 'cloud.rule_why.mgmt_port_open', 'cloud.rule_fix.mgmt_port_open'],
        no_firewall: ['cloud.rule.no_firewall', 'cloud.rule_why.no_firewall', 'cloud.rule_fix.no_firewall'],
        bucket_public: ['cloud.rule.bucket_public', 'cloud.rule_why.bucket_public', 'cloud.rule_fix.bucket_public'],
        snapshot_public: ['cloud.rule.snapshot_public', 'cloud.rule_why.snapshot_public', 'cloud.rule_fix.snapshot_public'],
        database_public: ['cloud.rule.database_public', 'cloud.rule_why.database_public', 'cloud.rule_fix.database_public'],
        root_no_mfa: ['cloud.rule.root_no_mfa', 'cloud.rule_why.root_no_mfa', 'cloud.rule_fix.root_no_mfa'],
        root_access_keys: ['cloud.rule.root_access_keys', 'cloud.rule_why.root_access_keys', 'cloud.rule_fix.root_access_keys'],
        key_old: ['cloud.rule.key_old', 'cloud.rule_why.key_old', 'cloud.rule_fix.key_old'],
        key_unused: ['cloud.rule.key_unused', 'cloud.rule_why.key_unused', 'cloud.rule_fix.key_unused'],
        disk_unencrypted: ['cloud.rule.disk_unencrypted', 'cloud.rule_why.disk_unencrypted', 'cloud.rule_fix.disk_unencrypted'],
        database_unencrypted: ['cloud.rule.database_unencrypted', 'cloud.rule_why.database_unencrypted', 'cloud.rule_fix.database_unencrypted'],
        audit_log_off: ['cloud.rule.audit_log_off', 'cloud.rule_why.audit_log_off', 'cloud.rule_fix.audit_log_off'],
        vm_exploited_vuln: ['cloud.rule.vm_exploited_vuln', 'cloud.rule_why.vm_exploited_vuln', 'cloud.rule_fix.vm_exploited_vuln']
    };

    const SEVERITY = {
        CRITICAL: 'vuln.severity.critical', HIGH: 'vuln.severity.high', MEDIUM: 'vuln.severity.medium',
        LOW: 'vuln.severity.low', UNKNOWN: 'vuln.severity.unknown'
    };
    const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

    // CollectError codes (backend/src/cloud/model.rs) and the route refusals of backend/src/cloud/routes.rs:
    // the server texts, so the view and the alerts agree
    const ERROR = {
        auth_failed: 'server_msg.cloud.error.auth_failed',
        permission_denied: 'server_msg.cloud.error.permission_denied',
        network: 'server_msg.cloud.error.network',
        rate_limited: 'server_msg.cloud.error.rate_limited',
        bad_answer: 'server_msg.cloud.error.bad_answer',
        not_allowed_host: 'server_msg.cloud.error.not_allowed_host',
        invalid_input: 'server_msg.cloud.error.invalid_input',
        not_found: 'server_msg.cloud.error.not_found',
        sync_running: 'server_msg.cloud.error.sync_running',
        account_disabled: 'server_msg.cloud.error.account_disabled',
        storage_error: 'server_msg.cloud.error.storage_error'
    };

    // codes only the sync stores (backend/src/cloud/sync.rs): a read cut at the resource limit, and a value
    // a rule needs that the provider does not report
    const SYNC_CODE = {
        too_many: 'cloud.code.too_many',
        not_reported: 'cloud.code.not_reported'
    };

    // `cloud_not_checked.api` of a read cut at the resource limit (sync.rs CAP_API)
    const CAP_API = 'limit:max_resources';
    const RULE_API = 'rule:';

    // last sync result of an account (cloud_accounts.last_status); null = never synced
    const STATUS = {
        ok: 'cloud.status.ok',
        partial: 'cloud.status.partial',
        error: 'cloud.status.error',
        running: 'cloud.status.running'
    };

    const has = (table, id) => Object.prototype.hasOwnProperty.call(table, id);

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // A fixed id's text, or the id itself (escaped by the caller) when this build does not know it
    function label(table, id) {
        if (!has(table, id)) return String(id === null || id === undefined ? '' : id);
        const key = table[id];
        return t(Array.isArray(key) ? key[0] : key);
    }

    function ruleTitle(id) {
        return label(RULE, id);
    }

    function ruleWhy(id) {
        return has(RULE, id) ? t(RULE[id][1]) : '';
    }

    function ruleFix(id) {
        return has(RULE, id) ? t(RULE[id][2]) : '';
    }

    function errorText(code) {
        if (code === null || code === undefined || code === '') return '';
        if (has(ERROR, code)) return t(ERROR[code]);
        if (has(SYNC_CODE, code)) return t(SYNC_CODE[code]);
        return t('cloud.error.unknown', { code: String(code) });
    }

    // what could not be read, as HTML: the resource limit and a rule's missing value in words, any other
    // api name (ec2:DescribeVolumes@eu-west-1, a token host…) as escaped code
    function apiCell(api) {
        const name = String(api === null || api === undefined ? '' : api);
        if (name === CAP_API) return esc(t('cloud.api.max_resources'));
        if (name.startsWith(RULE_API)) return esc(t('cloud.api.rule', { rule: ruleTitle(name.slice(RULE_API.length)) }));
        return `<code>${esc(name)}</code>`;
    }

    // Seconds since the epoch or an ISO date (the server's), shown in the user's language; any other text as is
    function when(value) {
        if (value === null || value === undefined || value === '') return t('cloud.never');
        const n = Number(value);
        const date = Number.isFinite(n) && n > 0 ? new Date(n * 1000) : new Date(String(value));
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(window.currentLang || undefined);
    }

    function severityOf(value) {
        const sev = String(value || '').toUpperCase();
        return has(SEVERITY, sev) ? sev : 'UNKNOWN';
    }

    function severityBadge(value) {
        const sev = severityOf(value);
        return `<span class="vuln-sev vuln-sev-${esc(sev.toLowerCase())}">${esc(t(SEVERITY[sev]))}</span>`;
    }

    function providerBadge(id) {
        return `<span class="cloud-provider cloud-provider-${esc(has(PROVIDER, id) ? id : 'other')}">${esc(label(PROVIDER, id))}</span>`;
    }

    // true/false/null as yes/no/"not readable" (null never means fine); `bad` is the dangerous value,
    // none for a neutral field
    function tri(value, bad) {
        if (value === null || value === undefined) return `<span class="cloud-unknown" title="${esc(t('cloud.value.unknown_help'))}">${esc(t('cloud.value.unknown'))}</span>`;
        const flag = value === true;
        const cls = bad === undefined ? 'cloud-plain' : (flag === bad ? 'cloud-bad' : 'cloud-good');
        return `<span class="${cls}">${esc(t(flag ? 'cloud.value.yes' : 'cloud.value.no'))}</span>`;
    }

    function textOrDash(value) {
        if (value === null || value === undefined || value === '') return '<span class="vuln-muted">—</span>';
        return esc(value);
    }

    function list(value) {
        const items = Array.isArray(value) ? value.filter(v => v !== null && v !== undefined && v !== '') : [];
        if (!items.length) return '<span class="vuln-muted">—</span>';
        return items.map(v => `<code>${esc(v)}</code>`).join(' ');
    }

    function listOf(data, key) {
        return data && Array.isArray(data[key]) ? data[key] : [];
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 5000);
    }

    // The text of a refused write: the CollectError code in `detail`, else the server message, else `fallback`
    function refusalText(data, fallback) {
        const body = data || {};
        if (typeof body.detail === 'string' && has(ERROR, body.detail)) return t(ERROR[body.detail]);
        if (body.msg && typeof window.serverText === 'function') {
            const text = window.serverText(body.msg, '');
            if (text) return text;
        }
        return fallback;
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.labels = { PROVIDER, KIND, RULE, SEVERITY, SEVERITY_ORDER, ERROR, SYNC_CODE, STATUS };
    Omnia.cloud.ui = {
        esc, label, ruleTitle, ruleWhy, ruleFix, errorText, apiCell, when, severityOf, severityBadge, providerBadge,
        tri, textOrDash, list, listOf, isAdmin, toast, refusalText
    };
})(window);
