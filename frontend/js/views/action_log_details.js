// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: readable details in the action log for the actions of sessions 3 and 4
// register_device (new_device_triage), open_incident (anomaly_incident), assign_department
// (device_assignment), quarantine_device (device_quarantine), run_nightly_scan (nightly_scan),
// wake_device (wake_on_lan), review_network_config (network_config_change). Used by views/action_log.js; an action without a renderer here keeps the
// generic key/value list. Hostnames, vendors and labels come from network scans and may be hostile:
// every value is escaped, and the risk only picks one of the fixed badge classes below.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    'use strict';

    const RISKS = ['low', 'unknown', 'suspicious'];
    // Threat severity → one of the fixed risk badge classes
    const SEVERITY_CLASS = { CRITICAL: 'suspicious', HIGH: 'suspicious', MEDIUM: 'unknown', LOW: 'low' };
    // Fixed check ids of network_config_change (backend/src/network_config_check.rs)
    const CHECKS = ['duplicate_ip', 'duplicate_mac', 'ip_conflict_seen', 'subnet_nearly_full', 'asset_outside_rules'];
    const MAX_LIST = 20;

    const esc = (value) => escapeHTML(value);

    function present(value) {
        return value !== null && value !== undefined && value !== '';
    }

    function line(label, value) {
        if (!present(value)) return '';
        const text = typeof value === 'object' ? JSON.stringify(value) : String(value);
        return `<div class="action-log-detail-line"><span class="action-log-detail-key">${esc(label)}</span><span class="action-log-detail-value">${esc(text)}</span></div>`;
    }

    function number(value, digits) {
        const n = Number(value);
        if (!present(value) || !Number.isFinite(n)) return '';
        return n.toLocaleString(window.currentLang || 'it', { maximumFractionDigits: digits });
    }

    function riskBadge(risk) {
        const known = RISKS.includes(risk) ? risk : 'unknown';
        const label = RISKS.includes(risk) ? t('action_log.risk.' + known) : String(risk || t('action_log.risk.unknown'));
        return `<div class="action-log-detail-line"><span class="action-log-detail-key">${t('action_log.detail.risk')}</span><span class="action-log-risk action-log-risk-${esc(known)}">${esc(label)}</span></div>`;
    }

    // What the fixed rules recognised (session 19e): the category and kind ids the server wrote,
    // shown through the IoT label tables; an id this build does not know is shown as text.
    function recognised(d) {
        const ui = Omnia.iot && Omnia.iot.ui;
        if (!ui || !present(d.iot_category) || d.iot_category === 'unknown') return '';
        const kind = typeof ui.kindText === 'function' ? ui.kindText({ category: d.iot_category, kind: d.iot_kind }) : '';
        const label = ui.categoryText(String(d.iot_category)) + (kind ? ' · ' + kind : '');
        const n = Math.max(0, Math.min(100, Math.round(Number(d.iot_confidence) || 0)));
        return line(t('action_log.detail.recognised_as'), t('action_log.detail.recognised_value', { label, n }));
    }

    // Open proposals only: the catalogue type and a fitting department, as text (Omnia.sectorSuggest
    // fills the slot after the render; nothing is assigned from here)
    function suggestionSlot(d, entry) {
        const open = entry && (entry.status === 'proposed' || entry.status === 'awaiting_confirmation');
        if (!open || !Omnia.sectorSuggest || !present(d.mac) || !present(d.iot_category)) return '';
        return `<div class="action-log-detail-line">${Omnia.sectorSuggest.slotHtml(d.mac, 'text')}</div>`;
    }

    function registerDevice(d, entry) {
        return [
            riskBadge(d.risk),
            line(t('action_log.detail.ip'), d.ip),
            line(t('action_log.detail.mac'), d.mac),
            line(t('action_log.detail.vendor'), d.vendor),
            line(t('action_log.detail.hostname'), d.hostname),
            line(t('action_log.detail.suggested_name'), d.suggested_name),
            line(t('action_log.detail.suggested_type'), d.suggested_type),
            recognised(d),
            suggestionSlot(d, entry)
        ].join('');
    }

    function openIncident(d) {
        const latency = number(d.latency_ms, 1);
        const loss = number(d.packet_loss, 1);
        return [
            line(t('action_log.detail.device'), d.device),
            line(t('action_log.detail.mac'), d.mac),
            line(t('action_log.detail.ip'), d.ip),
            line(t('action_log.detail.latency'), latency ? latency + ' ms' : ''),
            line(t('action_log.detail.packet_loss'), loss ? loss + ' %' : ''),
            line(t('action_log.detail.score'), number(d.score, 3)),
            line(t('action_log.detail.cycles'), number(d.cycles, 0))
        ].join('');
    }

    function assignDepartment(d) {
        const from = present(d.from) ? String(d.from) : t('action_log.detail.no_department');
        return [
            line(t('action_log.detail.department_change'), present(d.to) ? from + ' → ' + String(d.to) : ''),
            line(t('action_log.detail.cidr'), d.cidr),
            line(t('action_log.detail.ip'), d.ip),
            line(t('action_log.detail.mac'), d.mac)
        ].join('');
    }

    function formatTime(iso) {
        if (!present(iso)) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return String(iso);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    function list(value) {
        if (!Array.isArray(value)) return present(value) ? String(value) : '';
        return value.slice(0, MAX_LIST).map(String).join(', ');
    }

    function severityBadge(severity) {
        const text = present(severity) ? String(severity).toUpperCase() : '';
        if (!text) return '';
        const known = Object.prototype.hasOwnProperty.call(SEVERITY_CLASS, text) ? SEVERITY_CLASS[text] : 'unknown';
        return `<div class="action-log-detail-line"><span class="action-log-detail-key">${t('action_log.detail.severity')}</span><span class="action-log-risk action-log-risk-${esc(known)}">${esc(text)}</span></div>`;
    }

    function quarantineDevice(d) {
        return [
            severityBadge(d.severity),
            line(t('action_log.detail.threat_type'), d.threat_type),
            line(t('action_log.detail.ip'), d.ip),
            line(t('action_log.detail.mac'), d.mac),
            line(t('action_log.detail.hostname'), d.hostname),
            line(t('action_log.detail.vendor'), d.vendor)
        ].join('');
    }

    // The date is in the details when the server writes it, otherwise in the target "nightly:<date>"
    function runNightlyScan(d, entry) {
        const target = String(entry.target || '');
        const date = present(d.date) ? d.date : (target.startsWith('nightly:') ? target.slice('nightly:'.length) : '');
        return line(t('action_log.detail.scan_date'), date);
    }

    function wakeDevice(d) {
        return [
            line(t('action_log.detail.device'), d.name),
            line(t('action_log.detail.ip'), d.ip),
            line(t('action_log.detail.mac'), d.mac),
            line(t('action_log.detail.scan_starts'), formatTime(d.starts_at))
        ].join('');
    }

    // One translated sentence per fixed check id, filled with the counts and addresses
    function reviewNetworkConfig(d) {
        const check = String(d.check || '');
        const values = {
            count: number(d.count, 0) || '0',
            ips: list(d.ips),
            macs: list(d.macs),
            cidr: present(d.cidr) ? String(d.cidr) : ''
        };
        const sentence = CHECKS.includes(check)
            ? `<p class="action-log-detail-text">${esc(t('action_log.check.' + check, values))}</p>`
            : '';
        return [
            sentence,
            line(t('action_log.detail.ips'), values.ips),
            line(t('action_log.detail.macs'), values.macs),
            line(t('action_log.detail.cidr_subnet'), values.cidr),
            line(t('action_log.detail.count'), values.count),
            `<p class="action-log-detail-text">${esc(t('action_log.check.suggest_only'))}</p>`
        ].join('');
    }

    const RENDERERS = {
        register_device: registerDevice,
        open_incident: openIncident,
        assign_department: assignDepartment,
        quarantine_device: quarantineDevice,
        run_nightly_scan: runNightlyScan,
        wake_device: wakeDevice,
        review_network_config: reviewNetworkConfig
    };

    // Actions that still have something to show when the server wrote no details
    const WITHOUT_DETAILS = ['run_nightly_scan'];

    // Escaped HTML lines for the entry's details, or '' when the action has no readable renderer
    function render(entry) {
        const renderer = Object.prototype.hasOwnProperty.call(RENDERERS, entry.action) ? RENDERERS[entry.action] : null;
        let details = entry.details && typeof entry.details === 'object' ? entry.details : null;
        if (!details && WITHOUT_DETAILS.includes(entry.action)) details = {};
        if (!renderer || !details) return '';
        return renderer(details, entry);
    }

    // Fixed failure texts the server writes (handler outcomes, digest e-mail ids) → locale key suffix.
    // Matched exactly (trimmed, lower-case); any other text is shown as it is, escaped by the caller.
    const FAILURES = {
        'already registered': 'already_registered',
        'changed since': 'changed_since',
        'rule no longer matches': 'rule_no_longer_matches',
        'rule not found': 'rule_no_longer_matches',
        'asset not found': 'asset_not_found',
        'unknown department': 'unknown_department',
        'e-mail not sent': 'email_not_sent',
        'email_not_sent': 'email_not_sent',
        'email_failed': 'email_not_sent',
        'threat no longer active': 'threat_no_longer_active',
        'scan failed': 'scan_failed',
        'magic packet not sent': 'magic_packet_not_sent'
    };

    // Fixed reason ids of the activities and known failure texts get a sentence; anything else is
    // shown as it is
    function reason(value) {
        if (!present(value)) return value;
        const text = String(value).trim().toLowerCase();
        if (Object.prototype.hasOwnProperty.call(FAILURES, text)) {
            return tOpt('action_log.failure.' + FAILURES[text]) || value;
        }
        return /^[a-z0-9_]+$/.test(text) ? (tOpt('action_log.reason.' + text) || value) : value;
    }

    Omnia.actionLog = Object.assign(Omnia.actionLog || {}, { details: { render, reason } });
})();
