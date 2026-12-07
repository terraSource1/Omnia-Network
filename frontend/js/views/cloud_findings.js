// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud: the "Findings" tab of the Cloud view (cloud_view.js, session 16b, Admin only).
// GET /api/cloud/findings?state=open|resolved&account= returns the dangerous settings the fixed rules
// found (backend/src/cloud/model.rs RULE_IDS) and the parts of each account that could not be read
// (`not_checked`, with a CollectError code). Findings are listed most severe first; each one says what
// the rule means and what to do. With no open finding the tab says "no problems found by these rules"
// and lists them: never "compliant" or "safe", and what was not read is listed as "not checked", never
// as fine. Omnia only reads: fixing is done by the Admin in the provider's console.
// Resource names and finding details come from cloud APIs and are escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const STATES = { open: 'cloud.findings.state_open', resolved: 'cloud.findings.state_resolved' };
    const MAX_DETAIL_ITEMS = 10;
    const MAX_DETAIL_CHARS = 200;

    const state = { body: null, which: 'open', data: null, error: false, seq: 0 };

    const ui = () => Omnia.cloud.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.cloud.view;
    const labels = () => Omnia.cloud.labels;

    function rank(f) {
        const i = labels().SEVERITY_ORDER.indexOf(ui().severityOf(f.severity));
        return i < 0 ? labels().SEVERITY_ORDER.length : i;
    }

    function findings() {
        const list = state.data ? ui().listOf(state.data, 'findings') : [];
        return list.slice().sort((a, b) => (rank(a) - rank(b))
            || String(b.last_seen || '').localeCompare(String(a.last_seen || ''))
            || String(a.rule_id || '').localeCompare(String(b.rule_id || '')));
    }

    function notChecked() {
        return state.data ? ui().listOf(state.data, 'not_checked') : [];
    }

    function short(value) {
        const text = typeof value === 'string' ? value : JSON.stringify(value);
        const s = String(text === undefined ? '' : text);
        return s.length > MAX_DETAIL_CHARS ? `${s.slice(0, MAX_DETAIL_CHARS)}…` : s;
    }

    // the finding's own facts (port, sources, age…) as "key: value" lines
    function detailList(detail) {
        if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return '';
        const entries = Object.entries(detail).slice(0, MAX_DETAIL_ITEMS);
        if (!entries.length) return '';
        return `<ul class="cloud-detail">${entries.map(([k, v]) => `<li><code>${esc(k)}</code>: ${esc(short(v))}</li>`).join('')}</ul>`;
    }

    function explain(ruleId) {
        const why = ui().ruleWhy(ruleId);
        const fix = ui().ruleFix(ruleId);
        if (!why && !fix) return '';
        return `<details class="cloud-explain"><summary>${esc(t('cloud.findings.why_and_fix'))}</summary>
            <p>${esc(why)}</p><p><strong>${esc(t('cloud.findings.what_to_do'))}</strong> ${esc(fix)}</p></details>`;
    }

    function row(f) {
        const resource = f.resource_name ? esc(f.resource_name) : esc(t('cloud.findings.whole_account'));
        const when = state.which === 'resolved'
            ? esc(t('cloud.findings.resolved_at', { when: ui().when(f.resolved_at) }))
            : esc(t('cloud.findings.last_seen', { when: ui().when(f.last_seen) }));
        return `<tr class="${rank(f) === 0 ? 'vuln-row-kev' : ''}">
            <td>${ui().severityBadge(f.severity)}</td>
            <td><strong>${esc(ui().ruleTitle(f.rule_id))}</strong>
                <div>${resource} <span class="vuln-muted">· ${esc(view().accountName(f.account_id))}</span></div>
                ${detailList(f.detail)}${explain(f.rule_id)}</td>
            <td>${esc(ui().when(f.first_seen))}<div class="vuln-muted">${when}</div></td>
        </tr>`;
    }

    function summary(all) {
        const counts = {};
        all.forEach(f => { const s = ui().severityOf(f.severity); counts[s] = (counts[s] || 0) + 1; });
        return labels().SEVERITY_ORDER.filter(s => counts[s]).map(s => `${ui().severityBadge(s)} ${Number(counts[s])}`).join(' ');
    }

    function rulesList() {
        const items = Object.keys(labels().RULE).map(id => `<li><strong>${esc(ui().ruleTitle(id))}</strong>: ${esc(ui().ruleWhy(id))}
            <div class="vuln-muted">${esc(t('cloud.findings.what_to_do'))} ${esc(ui().ruleFix(id))}</div></li>`).join('');
        return `<details class="cloud-rules"><summary>${esc(t('cloud.findings.rules_title', { n: Object.keys(labels().RULE).length }))}</summary><ul>${items}</ul></details>`;
    }

    function noneBox() {
        const partial = notChecked().length ? `<p>${esc(t('cloud.findings.none_but_not_checked'))}</p>` : '';
        return `<div class="vuln-banner vuln-banner-info" role="status">
            <p><strong>${esc(t('cloud.findings.none_open'))}</strong></p>
            <p>${esc(t('cloud.findings.none_open_help'))}</p>${partial}
        </div>`;
    }

    function findingsHtml() {
        const all = findings();
        if (!all.length) {
            return state.which === 'open' ? noneBox() : `<p class="vuln-muted">${esc(t('cloud.findings.none_resolved'))}</p>`;
        }
        const head = ['cloud.col.severity', 'cloud.col.problem', 'cloud.col.first_seen'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<p class="cloud-summary">${summary(all)}</p>
            <div class="vuln-table-wrap"><table class="vuln-table cloud-table"><thead><tr>${head}</tr></thead>
            <tbody>${all.map(row).join('')}</tbody></table></div>`;
    }

    function notCheckedHtml() {
        const list = notChecked();
        if (!list.length) return '';
        const rows = list.map(n => `<tr>
            <td>${esc(view().accountName(n.account_id))}</td>
            <td>${ui().apiCell(n.api)}</td>
            <td>${esc(ui().errorText(n.code))}</td>
        </tr>`).join('');
        const head = ['cloud.col.account', 'cloud.col.api', 'cloud.col.reason'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<h4>${esc(t('cloud.not_checked.title', { n: list.length }))}</h4>
            <p class="vuln-muted">${esc(t('cloud.not_checked.help'))}</p>
            <div class="vuln-table-wrap"><table class="vuln-table cloud-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function contentHtml() {
        if (state.error) return `<p class="vuln-banner vuln-banner-warn" role="alert">${esc(t('cloud.findings.load_error'))}</p>`;
        if (!state.data) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        return `${findingsHtml()}${notCheckedHtml()}`;
    }

    function stateButton(id) {
        const active = state.which === id;
        return `<button type="button" class="cloud-subtab${active ? ' cloud-subtab-active' : ''}" aria-pressed="${active ? 'true' : 'false'}"
            data-on-click="Omnia.cloud.findings.showState" data-args="${esc(JSON.stringify([id]))}">${esc(t(STATES[id]))}</button>`;
    }

    function render() {
        if (!state.body) return;
        state.body.innerHTML = `
            <div class="cloud-subtabs" role="group" aria-label="${esc(t('cloud.tab.findings'))}">${Object.keys(STATES).map(stateButton).join('')}</div>
            <div id="cloud-findings-content">${contentHtml()}</div>
            ${rulesList()}`;
    }

    function refreshContent() {
        const box = state.body && state.body.querySelector('#cloud-findings-content');
        if (box) box.innerHTML = contentHtml();
    }

    async function load() {
        const seq = ++state.seq;
        const params = new URLSearchParams({ state: state.which });
        if (view().filter()) params.set('account', view().filter());
        let data = null;
        let error = false;
        try {
            const res = await Omnia.api.get(`/api/cloud/findings?${params.toString()}`, { withStatus: true });
            error = !res || !res.ok;
            data = res && res.ok ? res.data : null;
        } catch (e) {
            console.debug('Cloud findings not loaded', e);
            error = true;
        }
        if (seq !== state.seq) return;
        state.data = data;
        state.error = error;
        refreshContent();
    }

    function mount(body) {
        state.body = body;
        state.data = null;
        state.error = false;
        render();
        return load();
    }

    function showState(which) {
        if (!Object.prototype.hasOwnProperty.call(STATES, which)) return undefined;
        state.which = which;
        state.data = null;
        state.error = false;
        render();
        return load();
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.findings = { mount, showState };
})(window);
