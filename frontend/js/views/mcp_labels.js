// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// External AI agents (MCP, session 19c, part D): the shared texts and small helpers of the
// settings page (mcp_settings.js, mcp_token_form.js, mcp_calls.js) and the action log
// (action_log.js), which shows an agent's request with the agent's own words.
// Tool texts: mcp.tool.<name>.name / .description; a tool this build has no key for keeps the
// English description of the registry (GET /api/mcp/tools). Agent names, reasons, addresses and
// call flags come from the server and from the agents: every value is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // access_control::KNOWN_ROLES and role_level in the backend
    const ROLES = ['Administrator', 'IT Manager', 'Manager', 'Worker', 'Viewer'];
    const ROLE_LEVEL = { 'Administrator': 3, 'IT Manager': 3, 'Manager': 2, 'Worker': 1, 'Viewer': 0 };
    const LEVEL_RANK = { read: 0, operational: 1, management: 2, admin: 3 };
    // literal keys, so the unused-key check finds them
    const ROLE_KEYS = {
        'Administrator': 'mcp.role.administrator', 'IT Manager': 'mcp.role.it_manager',
        'Manager': 'mcp.role.manager', 'Worker': 'mcp.role.worker', 'Viewer': 'mcp.role.viewer'
    };
    const NEEDS_KEYS = {
        operational: 'mcp.form.needs.operational', management: 'mcp.form.needs.management', admin: 'mcp.form.needs.admin'
    };
    const STATUS_KEYS = { active: 'mcp.status.active', expired: 'mcp.status.expired', revoked: 'mcp.status.revoked' };
    const OUTCOME_KEYS = {
        ok: 'mcp.outcome.ok', refused: 'mcp.outcome.refused', invalid: 'mcp.outcome.invalid',
        error: 'mcp.outcome.error', rate_limited: 'mcp.outcome.rate_limited', denied: 'mcp.outcome.denied'
    };
    // refusal codes of the /api/mcp/ routes
    const ERROR_KEYS = {
        invalid_input: 'mcp.error.invalid_input', invalid_name: 'mcp.error.invalid_name',
        duplicate_name: 'mcp.error.duplicate_name', invalid_role: 'mcp.error.invalid_role',
        unknown_tool: 'mcp.error.unknown_tool', invalid_cidr: 'mcp.error.invalid_cidr',
        invalid_rate: 'mcp.error.invalid_rate', invalid_expiry: 'mcp.error.invalid_expiry',
        too_many: 'mcp.error.too_many', not_found: 'mcp.error.not_found',
        already_revoked: 'mcp.error.already_revoked', storage: 'mcp.error.storage',
        no_tools: 'mcp.error.no_tools', addresses_required: 'mcp.error.addresses_required'
    };
    const AGENT_PREFIX = 'mcp:';

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success');
    }

    function formatTime(iso) {
        if (!iso) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return String(iso);
        try {
            return date.toLocaleString(window.currentLang || 'it');
        } catch (e) {
            return date.toLocaleString();
        }
    }

    function roleName(role) {
        return Object.prototype.hasOwnProperty.call(ROLE_KEYS, role) ? t(ROLE_KEYS[role]) : String(role || '');
    }

    function roleLevel(role) {
        return Object.prototype.hasOwnProperty.call(ROLE_LEVEL, role) ? ROLE_LEVEL[role] : 0;
    }

    // an unknown level is read as the highest one (the safest)
    function toolLevel(tool) {
        const level = tool && tool.min_level;
        return Object.prototype.hasOwnProperty.call(LEVEL_RANK, level) ? LEVEL_RANK[level] : LEVEL_RANK.admin;
    }

    function roleAllows(role, tool) {
        return roleLevel(role) >= toolLevel(tool);
    }

    // Why the role cannot use the tool ('' when it can)
    function needsText(role, tool) {
        if (roleAllows(role, tool)) return '';
        const level = tool && Object.prototype.hasOwnProperty.call(NEEDS_KEYS, tool.min_level) ? tool.min_level : 'admin';
        return t(NEEDS_KEYS[level]);
    }

    function toolName(tool) {
        const name = String((tool && tool.name) || '');
        return tOpt('mcp.tool.' + name + '.name') || name;
    }

    function toolDescription(tool) {
        const name = String((tool && tool.name) || '');
        return tOpt('mcp.tool.' + name + '.description') || String((tool && tool.description) || '');
    }

    // active, expired or revoked
    function tokenStatus(token, now) {
        if (!token) return 'revoked';
        if (token.revoked_at) return 'revoked';
        const expires = token.expires_at ? new Date(token.expires_at).getTime() : NaN;
        if (Number.isFinite(expires) && expires <= (now || Date.now())) return 'expired';
        return 'active';
    }

    function statusText(status) {
        return t(STATUS_KEYS[status] || STATUS_KEYS.revoked);
    }

    function outcomeText(outcome) {
        return Object.prototype.hasOwnProperty.call(OUTCOME_KEYS, outcome) ? t(OUTCOME_KEYS[outcome]) : String(outcome || '');
    }

    function errorText(code, limits) {
        const key = Object.prototype.hasOwnProperty.call(ERROR_KEYS, code) ? ERROR_KEYS[code] : 'mcp.error.generic';
        const l = limits || {};
        return t(key, { min: l.rate_min || 10, max: code === 'too_many' ? (l.tokens_max || 32) : (l.rate_max || 600) });
    }

    // ---- an agent's request in the action log ----------------------------------------------------

    function isAgentEntry(entry) {
        return !!entry && typeof entry.actor === 'string' && entry.actor.startsWith(AGENT_PREFIX);
    }

    function agentInfo(entry) {
        const details = entry && entry.details && typeof entry.details === 'object' ? entry.details : {};
        return details.mcp && typeof details.mcp === 'object' ? details.mcp : {};
    }

    function agentName(entry) {
        const info = agentInfo(entry);
        return String(info.token_name || (isAgentEntry(entry) ? entry.actor.slice(AGENT_PREFIX.length) : ''));
    }

    // The actor cell: the agent's name marked as an external agent
    function actorHtml(entry) {
        if (!isAgentEntry(entry)) return esc(entry && entry.actor);
        return `<span class="mcp-actor" title="${esc(t('mcp.request.by', { name: agentName(entry) }))}">🤖 ${esc(agentName(entry))}</span>`;
    }

    // Who asked and the agent's reason, shown as the agent's words and never as Omnia's
    function requestHtml(entry) {
        if (!isAgentEntry(entry)) return '';
        const reason = agentInfo(entry).reason;
        const hasReason = typeof reason === 'string' && reason.trim() !== '';
        return `
            <div class="mcp-request">
                <div class="mcp-request-by">🤖 ${esc(t('mcp.request.by', { name: agentName(entry) }))}</div>
                ${hasReason ? `
                <figure class="mcp-agent-words">
                    <figcaption>${esc(t('mcp.request.reason'))}</figcaption>
                    <blockquote>${esc(reason)}</blockquote>
                </figure>` : `<p class="mcp-request-note">${esc(t('mcp.request.no_reason'))}</p>`}
                <p class="mcp-request-note">${esc(t('mcp.request.check'))}</p>
            </div>`;
    }

    // decided_by / actor as plain text: "mcp:<name>" (a request the agent withdrew) names the agent
    function personText(value) {
        const text = String(value === null || value === undefined ? '' : value);
        return text.startsWith(AGENT_PREFIX) ? t('mcp.request.agent', { name: text.slice(AGENT_PREFIX.length) }) : text;
    }

    // The keys of an agent's details the generic list would repeat
    function detailsWithoutAgent(details) {
        const copy = { ...(details || {}) };
        delete copy.mcp;
        return copy;
    }

    Omnia.mcp = Omnia.mcp || {};
    Omnia.mcp.labels = {
        ROLES, esc, isAdmin, toast, formatTime, roleName, roleLevel, roleAllows, needsText,
        toolName, toolDescription, tokenStatus, statusText, outcomeText, errorText
    };
    Omnia.mcp.request = { isAgentEntry, agentName, actorHtml, personText, html: requestHtml, detailsWithoutAgent };
})(window);
