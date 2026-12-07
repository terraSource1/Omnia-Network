// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: overview tab. GET /api/agent-shield/summary (counts plus the host-support object),
// the host-support banner with its reasons, the "Stop all agents" kill switch (POST kill-all, with
// confirmation) and the honest limits of the protection, said in plain words.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // summary field → label key, css modifier when the count is not zero
    const CARDS = [
        ['agents', 'agent_shield.card.agents', ''],
        ['managed', 'agent_shield.card.managed', ''],
        ['external', 'agent_shield.card.external', ''],
        ['running', 'agent_shield.card.running', 'as-card-live'],
        ['killed', 'agent_shield.card.killed', 'as-card-bad'],
        ['pending_approvals', 'agent_shield.card.pending_approvals', 'as-card-warn'],
        ['high_risk', 'agent_shield.card.high_risk', 'as-card-bad'],
        ['alerts_24h', 'agent_shield.card.alerts_24h', 'as-card-warn']
    ];
    const LIMITS = ['agent_shield.limits.copy', 'agent_shield.limits.guard', 'agent_shield.limits.echo'];

    const state = { slot: null, summary: null, error: false, busy: false };

    const ui = () => Omnia.agentShield.ui;
    const esc = value => ui().esc(value);

    function count(value) {
        const n = Number(value);
        return Number.isFinite(n) && n >= 0 ? n : 0;
    }

    function cardsHtml() {
        if (state.error) return `<p class="as-banner as-banner-warn" role="alert">${esc(t('agent_shield.summary_error'))}</p>`;
        const s = state.summary;
        if (!s) return `<p class="as-muted">${esc(t('loading'))}</p>`;
        return `<div class="as-cards">${CARDS.map(([field, key, css]) => {
            const n = count(s[field]);
            return `<div class="as-card ${n > 0 ? esc(css) : ''}"><div class="as-card-value">${Number(n)}</div><div class="as-card-label">${esc(t(key))}</div></div>`;
        }).join('')}</div>`;
    }

    // the server reports the OS family in lower case ("linux")
    const OS_NAMES = { linux: 'Linux', windows: 'Windows', macos: 'macOS', darwin: 'macOS' };

    function hostFacts(host) {
        const facts = [
            [t('agent_shield.host.os'), OS_NAMES[String(host.os || '').toLowerCase()] || host.os],
            [t('agent_shield.host.kernel'), host.kernel],
            [t('agent_shield.host.landlock_abi'), host.landlock_abi],
            [t('agent_shield.host.seccomp'), host.seccomp ? t('agent_shield.yes') : t('agent_shield.no')],
            [t('agent_shield.host.systemd_scope'), host.systemd_scope ? t('agent_shield.yes') : t('agent_shield.no')],
            [t('agent_shield.host.max_runs'), host.max_runs]
        ];
        return `<dl class="as-facts">${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v === null || v === undefined ? '—' : v)}</dd>`).join('')}</dl>`;
    }

    function hostHtml() {
        const host = state.summary && state.summary.host;
        if (!host || typeof host !== 'object') return '';
        const reasons = ui().ids(host.reasons);
        const list = reasons.length
            ? `<ul class="as-reasons">${reasons.map(r => `<li>${esc(ui().label(Omnia.agentShield.labels.HOST_REASON, r))}</li>`).join('')}</ul>`
            : '';
        const scopeNote = host.supported && !host.systemd_scope ? `<p class="as-muted">${esc(t('agent_shield.host.no_scope_note'))}</p>` : '';
        const css = host.supported ? 'as-banner-ok' : 'as-banner-warn';
        const head = host.supported ? t('agent_shield.host.supported') : t('agent_shield.host.unsupported');
        return `<div class="as-banner ${esc(css)}" role="status"><strong>${esc(head)}</strong>${list}${scopeNote}${hostFacts(host)}</div>`;
    }

    function killAllHtml() {
        return `<div class="glass-panel as-panel as-kill-panel">
            <h3>${esc(t('agent_shield.kill_all.title'))}</h3>
            <p class="as-muted">${esc(t('agent_shield.kill_all.help'))}</p>
            <button type="button" class="btn btn-danger as-btn-kill-all" ${state.busy ? 'disabled' : ''} data-on-click="Omnia.agentShield.overview.killAll">${esc(t('agent_shield.kill_all.button'))}</button>
        </div>`;
    }

    function limitsHtml() {
        return `<div class="glass-panel as-panel as-limits" role="note">
            <h3>${esc(t('agent_shield.limits.title'))}</h3>
            <p>${esc(t('agent_shield.limits.intro'))}</p>
            <ul>${LIMITS.map(key => `<li>${esc(t(key))}</li>`).join('')}</ul>
            <p class="as-muted">${esc(t('agent_shield.limits.guarantee'))}</p>
        </div>`;
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <div id="as-ov-cards" aria-live="polite">${cardsHtml()}</div>
            <div id="as-ov-host">${hostHtml()}</div>
            ${killAllHtml()}
            ${limitsHtml()}`;
    }

    // the poll only replaces the counts and the host banner
    function renderData() {
        const cards = state.slot && state.slot.querySelector('#as-ov-cards');
        const host = state.slot && state.slot.querySelector('#as-ov-host');
        if (!cards || !host) return render();
        cards.innerHTML = cardsHtml();
        host.innerHTML = hostHtml();
    }

    async function load() {
        try {
            state.summary = await Omnia.api.get(`/api/agent-shield/summary`);
            state.error = false;
            if (state.summary) Omnia.agentShield.view.setPending(state.summary.pending_approvals);
        } catch (e) {
            console.debug('Agent Shield summary not loaded', e);
            state.error = true;
        }
    }

    async function mount(slot) {
        state.slot = slot;
        render();
        await load();
        if (state.slot === slot) renderData();
    }

    async function refresh() {
        await load();
        renderData();
    }

    async function killAll() {
        if (state.busy) return;
        const ok = await ui().confirmDanger('agent_shield.kill_all.confirm_title', t('agent_shield.kill_all.confirm_text'), 'agent_shield.kill_all.button');
        if (!ok) return;
        state.busy = true;
        render();
        try {
            await Omnia.api.post(`/api/agent-shield/kill-all`, {});
            ui().toast(t('agent_shield.kill_all.done'), 'success');
        } catch (e) {
            console.debug('Agent Shield kill-all failed', e);
            ui().toast(ui().errorText(e), 'error');
        }
        state.busy = false;
        render();
        await Omnia.agentShield.view.reload();
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.overview = { mount, refresh, killAll };
})(window);
