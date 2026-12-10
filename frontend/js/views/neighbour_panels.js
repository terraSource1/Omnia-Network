// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Good neighbour (ADR 0001, sections 4 and 10): the two panels of the first-run questions, also
// shown in Settings › Security for installs whose setup is complete.
//   1. Existing security stack: GET /api/security/stack -> {tools: [{id, name, kind, active, evidence}]},
//      the admin's answer goes to GET/PUT /api/security/stack-ack (setting `security_stack_ack`).
//   2. Outbound consent: GET/PUT /api/egress/consent -> {consent: 'unset'|'granted'|'denied',
//      groups: [{id, enabled, hosts: [...]}]}; the group ids are threat_feeds, threat_news,
//      vuln_lists, update_check and rules_auto. Nothing is ticked by default.
// A 404 (the endpoint is not in this build) hides the panel. Every server value is escaped; the
// texts are neighbour.* in the five languages. The first-run wizard (neighbour_wizard.js) uses
// the same two panels with a "continue" button.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STACK_API = '/api/security/stack';
    const ACK_API = '/api/security/stack-ack';
    const CONSENT_API = '/api/egress/consent';
    // the group ids of GET /api/egress/consent, in the order they are shown, with their texts
    const GROUP_TEXT = {
        threat_feeds: ['neighbour.group.threat_feeds.name', 'neighbour.group.threat_feeds.desc'],
        threat_news: ['neighbour.group.threat_news.name', 'neighbour.group.threat_news.desc'],
        vuln_lists: ['neighbour.group.vuln_lists.name', 'neighbour.group.vuln_lists.desc'],
        update_check: ['neighbour.group.update_check.name', 'neighbour.group.update_check.desc'],
        rules_auto: ['neighbour.group.rules_auto.name', 'neighbour.group.rules_auto.desc']
    };
    const GROUPS = Object.keys(GROUP_TEXT);
    const STATE_TEXT = { unset: 'neighbour.egress.state.unset', granted: 'neighbour.egress.state.granted', denied: 'neighbour.egress.state.denied' };

    const esc = value => window.escapeHTML(String(value === null || value === undefined ? '' : value));
    const toast = (message, type) => { if (typeof window.showToast === 'function') window.showToast(message, type || 'success'); };

    // one open panel of each kind at a time: {root, opts, ...}
    const stack = { root: null, opts: {}, tools: [], ticked: new Set(), busy: false, error: false };
    const egress = { root: null, opts: {}, master: false, groups: [], busy: false, error: false, status: 'unset' };

    // 404 or an answer without the expected shape: this build has no such endpoint
    async function fetchJson(url) {
        try {
            return await Omnia.api.get(url, { orNull: true });
        } catch (e) {
            return null;
        }
    }

    // ---- existing security stack ------------------------------------------------------------------

    function toolHtml(tool) {
        const id = String(tool.id || '');
        return `<li class="neighbour-tool">
                <label>
                    <input type="checkbox" ${stack.ticked.has(id) ? 'checked' : ''} ${stack.busy ? 'disabled' : ''}
                           data-on-change="Omnia.neighbour.toggleTool" data-args="${esc(JSON.stringify([id, '$checked']))}">
                    <strong>${esc(tool.name || id)}</strong>
                </label>
                <span class="neighbour-badge ${tool.active ? 'neighbour-on' : 'neighbour-off'}">${esc(t(tool.active ? 'neighbour.stack.running' : 'neighbour.stack.installed'))}</span>
                ${tool.evidence ? `<small class="neighbour-evidence">${esc(tool.evidence)}</small>` : ''}
            </li>`;
    }

    function stackHtml() {
        const body = stack.error
            ? `<p class="neighbour-error" role="alert">${esc(t('neighbour.stack.error'))}</p>`
            : stack.tools.length
                ? `<p>${esc(t('neighbour.stack.found'))}</p><ul class="neighbour-tools">${stack.tools.map(toolHtml).join('')}</ul>`
                : `<p class="neighbour-hint">${esc(t('neighbour.stack.none'))}</p>`;
        return `<div class="neighbour-panel" id="neighbour-stack-panel">
                <h4>${esc(t('neighbour.stack.title'))}</h4>
                <p class="neighbour-hint">${esc(t('neighbour.stack.intro'))}</p>
                ${body}
                <div class="neighbour-actions">
                    <button type="button" class="btn btn-primary btn-sm" ${stack.busy ? 'disabled' : ''} data-on-click="Omnia.neighbour.saveStack">${esc(t(stack.opts.continueLabel ? 'neighbour.save_continue' : 'neighbour.save'))}</button>
                </div>
            </div>`;
    }

    function drawStack() {
        if (stack.root) stack.root.innerHTML = stackHtml();
    }

    // Resolves 'ok' (drawn) or 'unavailable' (the endpoint is not there: the caller skips the step)
    async function mountStack(root, opts) {
        Object.assign(stack, { root, opts: opts || {}, tools: [], ticked: new Set(), busy: false, error: false });
        const found = await fetchJson(STACK_API);
        if (!found || !Array.isArray(found.tools)) {
            if (root) root.innerHTML = '';
            return 'unavailable';
        }
        stack.tools = found.tools.filter(tool => tool && typeof tool.id === 'string');
        const ack = await fetchJson(ACK_API);
        // first time: every tool that is running is proposed; later: what the admin answered
        const answered = ack && ack.acknowledged && Array.isArray(ack.tools);
        const proposed = answered ? ack.tools : stack.tools.filter(tool => tool.active).map(tool => tool.id);
        stack.ticked = new Set(proposed);
        drawStack();
        return 'ok';
    }

    function toggleTool(id, checked) {
        if (checked) stack.ticked.add(String(id));
        else stack.ticked.delete(String(id));
    }

    async function saveStack() {
        if (stack.busy) return;
        stack.busy = true;
        stack.error = false;
        drawStack();
        let ok = false;
        try {
            const res = await Omnia.api.put(ACK_API, { tools: Array.from(stack.ticked) }, { withStatus: true });
            ok = !!(res && res.ok);
        } catch (e) { /* the error text below */ }
        stack.busy = false;
        stack.error = !ok;
        drawStack();
        if (!ok) return;
        toast(t('neighbour.stack.saved'));
        if (typeof stack.opts.onSaved === 'function') stack.opts.onSaved();
    }

    // ---- outbound consent -------------------------------------------------------------------------

    function groupHtml(group) {
        const id = String(group.id);
        const hosts = (Array.isArray(group.hosts) ? group.hosts : []).map(host => `<code>${esc(host)}</code>`).join(' ');
        return `<li class="neighbour-group">
                <label>
                    <input type="checkbox" ${group.enabled ? 'checked' : ''} ${egress.master && !egress.busy ? '' : 'disabled'}
                           data-on-change="Omnia.neighbour.toggleGroup" data-args="${esc(JSON.stringify([id, '$checked']))}">
                    <strong>${esc(t(GROUP_TEXT[id][0]))}</strong>
                </label>
                <small>${esc(t(GROUP_TEXT[id][1]))}</small>
                <span class="neighbour-hosts">${esc(t('neighbour.egress.hosts'))} ${hosts || esc(t('neighbour.egress.no_hosts'))}</span>
            </li>`;
    }

    function egressHtml() {
        const body = egress.error ? `<p class="neighbour-error" role="alert">${esc(t('neighbour.egress.error'))}</p>` : '';
        return `<div class="neighbour-panel" id="neighbour-egress-panel">
                <h4>${esc(t('neighbour.egress.title'))}</h4>
                <p class="neighbour-hint">${esc(t('neighbour.egress.intro'))}</p>
                <p class="neighbour-status">${esc(t(STATE_TEXT[egress.status]))}</p>
                <label class="neighbour-master">
                    <input type="checkbox" ${egress.master ? 'checked' : ''} ${egress.busy ? 'disabled' : ''}
                           data-on-change="Omnia.neighbour.toggleMaster" data-args='["$checked"]'>
                    <strong>${esc(t('neighbour.egress.master'))}</strong>
                </label>
                <ul class="neighbour-groups">${egress.groups.map(groupHtml).join('')}</ul>
                ${body}
                <div class="neighbour-actions">
                    <button type="button" class="btn btn-primary btn-sm" ${egress.busy ? 'disabled' : ''} data-on-click="Omnia.neighbour.saveEgress">${esc(t(egress.opts.continueLabel ? 'neighbour.save_continue' : 'neighbour.save'))}</button>
                </div>
            </div>`;
    }

    function drawEgress() {
        if (egress.root) egress.root.innerHTML = egressHtml();
    }

    // The answer's groups in the documented order; an unknown group is left out, a missing one is off
    function readGroups(answer) {
        const byId = new Map((Array.isArray(answer.groups) ? answer.groups : []).filter(g => g && typeof g.id === 'string').map(g => [g.id, g]));
        return GROUPS.filter(id => byId.has(id)).map(id => ({ id, enabled: !!byId.get(id).enabled, hosts: byId.get(id).hosts }));
    }

    async function mountEgress(root, opts) {
        Object.assign(egress, { root, opts: opts || {}, groups: [], busy: false, error: false, master: false, status: 'unset' });
        const answer = await fetchJson(CONSENT_API);
        if (!answer || !Array.isArray(answer.groups)) {
            if (root) root.innerHTML = '';
            return 'unavailable';
        }
        egress.status = ['granted', 'denied'].includes(answer.consent) ? answer.consent : 'unset';
        egress.master = egress.status === 'granted';
        egress.groups = readGroups(answer);
        drawEgress();
        return 'ok';
    }

    function toggleMaster(checked) {
        egress.master = !!checked;
        drawEgress();
    }

    function toggleGroup(id, checked) {
        const group = egress.groups.find(item => item.id === id);
        if (group) group.enabled = !!checked;
    }

    async function saveEgress() {
        if (egress.busy) return;
        // nothing ticked is a "no": the master switch alone allows nothing
        const any = egress.groups.some(group => group.enabled);
        const consent = egress.master && any ? 'granted' : 'denied';
        const body = { consent, groups: egress.groups.map(group => ({ id: group.id, enabled: consent === 'granted' && group.enabled })) };
        egress.busy = true;
        egress.error = false;
        drawEgress();
        let ok = false;
        try {
            const res = await Omnia.api.put(CONSENT_API, body, { withStatus: true });
            ok = !!(res && res.ok);
        } catch (e) { /* the error text below */ }
        egress.busy = false;
        egress.error = !ok;
        if (ok) {
            egress.status = consent;
            egress.master = consent === 'granted';
            egress.groups = egress.groups.map(group => ({ ...group, enabled: body.groups.find(item => item.id === group.id).enabled }));
        }
        drawEgress();
        if (!ok) return;
        toast(t('neighbour.egress.saved'));
        if (typeof egress.opts.onSaved === 'function') egress.opts.onSaved();
    }

    // ---- the Settings card ------------------------------------------------------------------------

    async function mountSettings(root) {
        if (!root) return;
        root.innerHTML = `<p class="neighbour-intro">${esc(t('neighbour.intro'))}</p><div id="neighbour-stack-slot"></div><div id="neighbour-egress-slot"></div>`;
        const results = await Promise.all([mountStack(root.querySelector('#neighbour-stack-slot')), mountEgress(root.querySelector('#neighbour-egress-slot'))]);
        if (results.every(result => result === 'unavailable')) root.insertAdjacentHTML('beforeend', `<p class="neighbour-hint">${esc(t('neighbour.unavailable'))}</p>`);
    }

    // the inside of the Settings card (settings.js wraps it as #cfg-neighbour-card)
    function renderCard() {
        return `<div class="settings-card-header"><div>
                    <h3><span>🤝</span> ${esc(t('config.sec.neighbour.name'))}</h3>
                </div></div><div id="neighbour-root"></div>`;
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderNeighbourCard = renderCard;
    Omnia.neighbour = {
        mountStack, mountEgress, mountSettings, toggleTool, saveStack, toggleMaster, toggleGroup, saveEgress,
        state: { stack, egress }
    };
})(window);
