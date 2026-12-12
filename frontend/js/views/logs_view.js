// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: view "Logs and file integrity" (route "registro-log" / "logs").
// GET /api/logs/status (switches, receiver, caps) and GET /api/logs/events (search, newest first,
// "older" pages with before_id). Every log field comes from a PC, a device or Wazuh: attacker
// data, always escaped. The cards around the search live in logs_settings.js (Omnia.logs.settings),
// fim_panel.js (Omnia.logs.fim) and wazuh_settings.js (Omnia.logs.wazuh).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.logs = Omnia.logs || {};

    const PAGE = 100;
    const HOURS = [1, 24, 168, 720];
    // literal key tables (the unused-key check reads keys as written)
    const RULE_KEYS = {
        'linux.ssh_failed_password': 'logs.rule.linux.ssh_failed_password',
        'linux.ssh_invalid_user': 'logs.rule.linux.ssh_invalid_user',
        'linux.ssh_accepted': 'logs.rule.linux.ssh_accepted',
        'linux.sudo_auth_failure': 'logs.rule.linux.sudo_auth_failure',
        'linux.sudo_incorrect_password': 'logs.rule.linux.sudo_incorrect_password',
        'linux.su_auth_failure': 'logs.rule.linux.su_auth_failure',
        'win.failed_logon': 'logs.rule.win.failed_logon',
        'win.logon_success': 'logs.rule.win.logon_success',
        'win.account_created': 'logs.rule.win.account_created',
        'win.added_to_group': 'logs.rule.win.added_to_group',
        'win.log_cleared': 'logs.rule.win.log_cleared',
        'win.service_installed': 'logs.rule.win.service_installed',
        'fim.baseline': 'logs.rule.fim.baseline',
        'fim.added': 'logs.rule.fim.added',
        'fim.changed': 'logs.rule.fim.changed',
        'fim.removed': 'logs.rule.fim.removed',
        'fim.truncated': 'logs.rule.fim.truncated'
    };
    const ORIGIN_KEYS = { syslog: 'logs.origin.syslog', agent: 'logs.origin.agent', fim: 'logs.origin.fim', wazuh: 'logs.origin.wazuh' };
    const SEVERITY_KEYS = ['logs.sev.0', 'logs.sev.1', 'logs.sev.2', 'logs.sev.3', 'logs.sev.4', 'logs.sev.5', 'logs.sev.6', 'logs.sev.7'];
    const HOUR_KEYS = { 1: 'logs.filter.hours_1', 24: 'logs.filter.hours_24', 168: 'logs.filter.hours_168', 720: 'logs.filter.hours_720' };
    const COLUMNS = ['logs.col.time', 'logs.col.origin', 'logs.col.host', 'logs.col.severity', 'logs.col.rule', 'logs.col.source', 'logs.col.user', 'logs.col.message'];

    const state = {
        root: null, status: null, statusError: false, events: [], loading: false, error: false,
        more: false, filters: { q: '', rule: '', origin: '', hours: 24 }, seq: 0
    };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // server times are Unix seconds
    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return '—';
        return new Date(n * 1000).toLocaleString();
    }

    function ruleLabel(rule) {
        if (!rule) return '—';
        if (RULE_KEYS[rule]) return t(RULE_KEYS[rule]);
        const wazuh = /^wazuh\.(\d{1,10})$/.exec(rule);
        if (wazuh) return t('logs.rule.wazuh', { n: wazuh[1] });
        return rule;
    }

    function severityCell(sev) {
        const n = Math.max(0, Math.min(7, Number(sev) || 0));
        const level = n <= 2 ? 'critical' : n <= 3 ? 'error' : n <= 4 ? 'warning' : 'info';
        return `<span class="logs-sev logs-sev-${level}">${esc(t(SEVERITY_KEYS[n]))}</span>`;
    }

    // a FIM row's message is the path; the baseline and truncated rows' message is a file count
    function messageCell(e) {
        if (e.rule_id === 'fim.baseline') return esc(t('logs.fim_baseline_files', { n: Number(e.message) || 0 }));
        if (e.rule_id === 'fim.truncated') return esc(t('logs.fim_truncated_files', { n: Number(e.message) || 0 }));
        return esc(e.message);
    }

    // the server pages by arrival (id); agents send batches late, so the rows are shown newest event first
    function byTime(events) {
        const at = e => Number(e.event_ts || e.received_at) || 0;
        return events.slice().sort((a, b) => at(b) - at(a) || Number(b.id) - Number(a.id));
    }

    function renderRow(e) {
        const origin = ORIGIN_KEYS[e.origin] ? t(ORIGIN_KEYS[e.origin]) : e.origin;
        const rule = ruleLabel(e.rule_id);
        // a Windows rule already names its event number ("... (7045)"): not twice
        const eventId = e.event_id && !rule.includes(`(${Number(e.event_id)})`) ? ` <span class="logs-muted">#${Number(e.event_id)}</span>` : '';
        return `<tr>
            <td>${esc(when(e.event_ts || e.received_at))}</td>
            <td>${esc(origin)}</td>
            <td>${esc(e.host || '—')}${e.app ? ` <span class="logs-muted">${esc(e.app)}</span>` : ''}</td>
            <td>${severityCell(e.severity)}</td>
            <td>${esc(rule)}${eventId}</td>
            <td>${esc(e.src_ip || '—')}</td>
            <td>${esc(e.user_name || '—')}</td>
            <td class="logs-message">${messageCell(e)}</td>
        </tr>`;
    }

    function renderStatus() {
        if (state.statusError) return `<p class="logs-warning" role="alert">${esc(t('logs.status_error'))}</p>`;
        const s = state.status;
        if (!s) return `<p>${esc(t('loading'))}</p>`;
        const env = s.env || {};
        const warnings = [];
        if (!env.logs) warnings.push(t('logs.env_off'));
        else if (!env.syslog) warnings.push(t('logs.syslog_env_off'));
        const syslog = s.syslog || {};
        let receiver;
        if (!syslog.enabled) receiver = t('logs.syslog.state_off');
        else if (syslog.listening) receiver = t('logs.syslog.state_listening', { address: syslog.address });
        else receiver = t('logs.syslog.state_not_listening', { address: syslog.address });
        const stats = syslog.stats || {};
        const rows = (s.summary && Number(s.summary.rows)) || 0;
        const caps = s.caps || {};
        return `${warnings.map(w => `<p class="logs-warning" role="alert">${esc(w)}</p>`).join('')}
            <p class="logs-state">${esc(receiver)}</p>
            <p class="logs-muted">${esc(t('logs.syslog.counters', {
                accepted: Number(stats.accepted) || 0, source: Number(stats.dropped_source) || 0, queue: Number(stats.dropped_queue) || 0
            }))}</p>
            <p class="logs-muted">${esc(t('logs.caps', {
                rows, cap: Number(caps.rows) || 0, days: Number(s.retention_days) || 0, chars: Number(caps.message_chars) || 0
            }))}${s.lite ? ' ' + esc(t('logs.lite')) : ''}</p>`;
    }

    function renderFilters() {
        const f = state.filters;
        const rules = Object.keys(RULE_KEYS).map(r => `<option value="${esc(r)}" ${f.rule === r ? 'selected' : ''}>${esc(t(RULE_KEYS[r]))}</option>`).join('');
        const origins = Object.keys(ORIGIN_KEYS).map(o => `<option value="${esc(o)}" ${f.origin === o ? 'selected' : ''}>${esc(t(ORIGIN_KEYS[o]))}</option>`).join('');
        const hours = HOURS.map(h => `<option value="${Number(h)}" ${f.hours === h ? 'selected' : ''}>${esc(t(HOUR_KEYS[h]))}</option>`).join('');
        return `<form class="logs-filters" data-on-submit="Omnia.logs.view.search" data-args='["$event"]'>
            <label>${esc(t('logs.filter.text'))}
                <input type="search" id="logs-q" maxlength="100" value="${esc(f.q)}" autocomplete="off" spellcheck="false">
            </label>
            <label>${esc(t('logs.filter.rule'))}
                <select id="logs-rule"><option value="">${esc(t('logs.filter.all'))}</option>${rules}</select>
            </label>
            <label>${esc(t('logs.filter.origin'))}
                <select id="logs-origin"><option value="">${esc(t('logs.filter.all'))}</option>${origins}</select>
            </label>
            <label>${esc(t('logs.filter.period'))}
                <select id="logs-hours">${hours}</select>
            </label>
            <button type="submit" class="btn btn-primary">${esc(t('logs.filter.search'))}</button>
        </form>`;
    }

    function renderTable() {
        if (state.error) return `<p class="logs-warning" role="alert">${esc(t('logs.search_error'))}</p>`;
        if (state.loading && !state.events.length) return `<p>${esc(t('loading'))}</p>`;
        if (!state.events.length) return `<p class="logs-muted">${esc(t('logs.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const more = state.more ? `<button type="button" class="btn" data-on-click="Omnia.logs.view.older" ${state.loading ? 'disabled' : ''}>${esc(t('logs.older'))}</button>` : '';
        return `<div class="logs-table-wrap"><table class="logs-table">
                <thead><tr>${head}</tr></thead>
                <tbody>${byTime(state.events).map(renderRow).join('')}</tbody>
            </table></div>${more}`;
    }

    function renderSearch() {
        const slot = state.root && state.root.querySelector('#logs-search');
        if (slot) slot.innerHTML = `${renderFilters()}<div aria-live="polite">${renderTable()}</div>`;
    }

    function renderStatusSlot() {
        const slot = state.root && state.root.querySelector('#logs-status');
        if (slot) slot.innerHTML = renderStatus();
    }

    function renderShell() {
        state.root.innerHTML = `
            <div class="logs-view">
                <header class="logs-header">
                    <h2>📜 ${esc(t('logs.title'))}</h2>
                    <p class="logs-muted">${esc(t('logs.subtitle'))}</p>
                </header>
                <section class="settings-card" id="logs-status" aria-live="polite"></section>
                <section class="settings-card">
                    <h3>🔎 ${esc(t('logs.search_title'))}</h3>
                    <div id="logs-search"></div>
                </section>
                <div id="logs-settings-slot"></div>
                <div id="logs-fim-slot"></div>
                <div id="logs-wazuh-slot"></div>
            </div>`;
        renderStatusSlot();
        renderSearch();
    }

    function query(beforeId) {
        const f = state.filters;
        const params = new URLSearchParams({ limit: String(PAGE), hours: String(f.hours) });
        if (f.q) params.set('q', f.q);
        if (f.rule) params.set('rule', f.rule);
        if (f.origin) params.set('origin', f.origin);
        if (beforeId) params.set('before_id', String(beforeId));
        return '/api/logs/events?' + params.toString();
    }

    async function loadEvents(append) {
        const seq = ++state.seq;
        const last = append && state.events.length ? state.events[state.events.length - 1].id : null;
        state.loading = true;
        state.error = false;
        renderSearch();
        try {
            const data = await Omnia.api.get(query(last));
            if (seq !== state.seq) return;
            const rows = Array.isArray(data && data.events) ? data.events : [];
            state.events = append ? state.events.concat(rows) : rows;
            state.more = rows.length >= PAGE;
        } catch (e) {
            if (seq !== state.seq) return;
            console.debug('Logs: search failed', e);
            state.error = true;
        }
        state.loading = false;
        renderSearch();
    }

    async function loadStatus() {
        try {
            state.status = await Omnia.api.get('/api/logs/status');
            state.statusError = false;
        } catch (e) {
            console.debug('Logs: status not read', e);
            state.statusError = true;
        }
        renderStatusSlot();
    }

    function search(event) {
        if (event && typeof event.preventDefault === 'function') event.preventDefault();
        const root = state.root;
        if (!root) return;
        const value = id => { const el = root.querySelector(id); return el ? String(el.value || '').trim() : ''; };
        const hours = Number(value('#logs-hours'));
        state.filters = {
            q: value('#logs-q').slice(0, 100),
            rule: Object.prototype.hasOwnProperty.call(RULE_KEYS, value('#logs-rule')) ? value('#logs-rule') : '',
            origin: Object.prototype.hasOwnProperty.call(ORIGIN_KEYS, value('#logs-origin')) ? value('#logs-origin') : '',
            hours: HOURS.includes(hours) ? hours : 24
        };
        loadEvents(false);
    }

    function older() {
        if (!state.loading && state.more) loadEvents(true);
    }

    // the settings card calls it after a save: the receiver state changes
    function refreshStatus() {
        loadStatus();
    }

    async function renderLogsView(container) {
        state.root = container;
        state.events = [];
        state.status = null;
        renderShell();
        const settingsSlot = container.querySelector('#logs-settings-slot');
        if (Omnia.logs.settings && settingsSlot) Omnia.logs.settings.mount(settingsSlot, refreshStatus);
        const fimSlot = container.querySelector('#logs-fim-slot');
        if (Omnia.logs.fim && fimSlot) Omnia.logs.fim.mount(fimSlot);
        const wazuhSlot = container.querySelector('#logs-wazuh-slot');
        if (Omnia.logs.wazuh && wazuhSlot) Omnia.logs.wazuh.mount(wazuhSlot);
        await Promise.all([loadStatus(), loadEvents(false)]);
    }

    Omnia.logs.view = { search, older, refreshStatus };
    window.renderLogsView = renderLogsView;
})(window);
