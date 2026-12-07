// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → Autodifesa (session 19k, part D): the security audit log, a hash chain each entry of
// which seals the one before (audit_chain.rs). Paged, filtered by event, with "Verify chain".
// Routes (Admin only):
//   GET /api/security/audit?page=&per_page=&event=   {items: [{id, at, actor, ip, event, details}], total}
//   GET /api/security/audit/verify                    {ok, checked, broken_at}
// Actors, addresses and details come from the server (a failed login carries the typed user name):
// all escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const L = () => Omnia.selfDefense.labels;
    const esc = (value) => L().esc(value);
    const AUDIT = '/api/security/audit';
    const VERIFY = '/api/security/audit/verify';
    const PER_PAGE = 25;
    // list: null (loading) | {missing} | {failed} | {items, total}
    const state = { page: 1, event: '', list: null, verify: null, busy: false };

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function redraw() {
        if (Omnia.selfDefense.view) Omnia.selfDefense.view.render();
    }

    function pages() {
        const total = state.list && Number(state.list.total) > 0 ? Number(state.list.total) : 0;
        return Math.max(1, Math.ceil(total / PER_PAGE));
    }

    // ---- rendering --------------------------------------------------------------------------------

    function filterHtml() {
        const options = L().FILTER_EVENTS.map(event =>
            `<option value="${esc(event)}" ${state.event === event ? 'selected' : ''}>${esc(L().eventText(event))}</option>`).join('');
        return `
            <label class="sd-filter">
                <span>${esc(t('self_defense.audit.filter'))}</span>
                <select data-on-change="Omnia.selfDefense.audit.setEvent" data-args='["$value"]'>
                    <option value="" ${state.event ? '' : 'selected'}>${esc(t('self_defense.audit.all_events'))}</option>
                    ${options}
                </select>
            </label>`;
    }

    function verifyHtml() {
        const result = state.verify;
        if (!result) return '';
        if (result.missing) return `<p class="sd-hint sd-missing">${esc(t('self_defense.not_available'))}</p>`;
        if (result.failed) return `<p class="sd-error" role="alert">${esc(t('self_defense.audit.verify_error'))}</p>`;
        if (result.ok === true) {
            return `<p class="sd-verify sd-verify-ok" role="status">✅ ${esc(t('self_defense.audit.verify_ok', { count: Number(result.checked) || 0 }))}</p>`;
        }
        return `<p class="sd-verify sd-verify-broken" role="alert">⚠️ ${esc(t('self_defense.audit.verify_broken', { id: result.broken_at, count: Number(result.checked) || 0 }))}</p>`;
    }

    function rowsHtml(items) {
        return items.map(item => `
            <tr>
                <td class="sd-num">${esc(item.id)}</td>
                <td>${esc(L().formatTime(item.at))}</td>
                <td>${esc(L().eventText(item.event))}</td>
                <td>${esc(item.actor)}</td>
                <td><code>${esc(item.ip)}</code></td>
                <td class="sd-details">${esc(item.details)}</td>
            </tr>`).join('');
    }

    function tableHtml() {
        const list = state.list;
        if (!list) return `<p class="sd-hint">${esc(t('self_defense.loading'))}</p>`;
        if (list.missing) return `<p class="sd-hint sd-missing">${esc(t('self_defense.not_available'))}</p>`;
        if (list.failed) return `<p class="sd-error" role="alert">${esc(t('self_defense.load_error'))}</p>`;
        if (!list.items.length) return `<p class="sd-hint">${esc(t('self_defense.audit.empty'))}</p>`;
        const last = pages();
        return `
            <div class="sd-table-wrap">
                <table class="sd-table">
                    <thead><tr>
                        <th>#</th>
                        <th>${esc(t('self_defense.audit.col_at'))}</th>
                        <th>${esc(t('self_defense.audit.col_event'))}</th>
                        <th>${esc(t('self_defense.audit.col_actor'))}</th>
                        <th>${esc(t('self_defense.audit.col_ip'))}</th>
                        <th>${esc(t('self_defense.audit.col_details'))}</th>
                    </tr></thead>
                    <tbody>${rowsHtml(list.items)}</tbody>
                </table>
            </div>
            <div class="sd-pager">
                <button type="button" class="btn" ${state.page <= 1 || state.busy ? 'disabled' : ''}
                        data-on-click="Omnia.selfDefense.audit.goTo" data-args="${args([state.page - 1])}">‹ ${esc(t('self_defense.audit.previous'))}</button>
                <span class="sd-hint">${esc(t('self_defense.audit.page', { page: state.page, pages: last, total: Number(list.total) || 0 }))}</span>
                <button type="button" class="btn" ${state.page >= last || state.busy ? 'disabled' : ''}
                        data-on-click="Omnia.selfDefense.audit.goTo" data-args="${args([state.page + 1])}">${esc(t('self_defense.audit.next'))} ›</button>
            </div>`;
    }

    function html() {
        return `
            <div class="settings-card sd-card" id="sd-card-audit">
                <div class="settings-card-header">
                    <div>
                        <h3><span>📜</span> ${esc(t('self_defense.audit.title'))}</h3>
                        <p>${esc(t('self_defense.audit.intro'))}</p>
                    </div>
                </div>
                <div class="sd-audit-bar">
                    ${filterHtml()}
                    <button type="button" class="btn" ${state.busy ? 'disabled' : ''}
                            data-on-click="Omnia.selfDefense.audit.verify">${esc(t('self_defense.audit.verify'))}</button>
                </div>
                ${verifyHtml()}
                ${tableHtml()}
            </div>`;
    }

    // ---- loading and actions ------------------------------------------------------------------------

    function listUrl() {
        const query = new URLSearchParams({ page: String(state.page), per_page: String(PER_PAGE) });
        if (state.event) query.set('event', state.event);
        return AUDIT + '?' + query.toString();
    }

    async function load() {
        try {
            const { ok, status, data } = await Omnia.api.get(listUrl(), { withStatus: true });
            if (!ok) state.list = status === 404 ? { missing: true } : { failed: true };
            else state.list = { items: data && Array.isArray(data.items) ? data.items : [], total: data ? Number(data.total) || 0 : 0 };
        } catch (e) {
            state.list = { failed: true };
        }
    }

    async function refresh() {
        state.busy = true;
        redraw();
        await load();
        state.busy = false;
        redraw();
    }

    function goTo(page) {
        const target = Math.min(Math.max(1, Number(page) || 1), pages());
        if (target === state.page && state.list && !state.list.failed) return Promise.resolve();
        state.page = target;
        return refresh();
    }

    function setEvent(event) {
        const value = String(event || '');
        state.event = L().FILTER_EVENTS.includes(value) ? value : '';
        state.page = 1;
        return refresh();
    }

    async function verify() {
        if (state.busy) return;
        state.busy = true;
        redraw();
        try {
            const { ok, status, data } = await Omnia.api.get(VERIFY, { withStatus: true });
            if (!ok) state.verify = status === 404 ? { missing: true } : { failed: true };
            else state.verify = data && typeof data === 'object' ? data : { failed: true };
        } catch (e) {
            state.verify = { failed: true };
        }
        state.busy = false;
        redraw();
    }

    Omnia.selfDefense = Omnia.selfDefense || {};
    Omnia.selfDefense.audit = { load, html, goTo, setEvent, verify, state, PER_PAGE };
})(window);
