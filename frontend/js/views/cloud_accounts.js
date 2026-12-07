// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Cloud: the "Accounts" tab of the Cloud view (cloud_view.js, session 16b, Admin only).
// Lists the cloud accounts (GET /api/cloud/accounts, read by the view): provider, name, last sync and
// its result, the last error as a fixed text (server_msg.cloud.error.<code>), the counts. Actions:
// test the key (POST /api/cloud/accounts/:id/test), sync now (POST .../sync: 202 started, 409 already
// running), edit (cloud_account_form.js) and delete (DELETE /api/cloud/accounts/:id, after a
// confirmation: it also deletes that account's inventory and findings). Credentials are never shown:
// the server only says whether they are set. Account names are attacker-controllable: escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['cloud.col.provider', 'cloud.col.name', 'cloud.col.status', 'cloud.col.last_sync',
        'cloud.col.resources', 'cloud.col.findings_open', 'cloud.col.not_checked', 'cloud.col.actions'];

    const state = { body: null, busy: {} };

    const ui = () => Omnia.cloud.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.cloud.view;

    function count(account, key) {
        return Number(account && account.counts && account.counts[key]) || 0;
    }

    function statusCell(a) {
        const status = a.last_status;
        const known = status === null || status === undefined || status === ''
            ? `<span class="vuln-muted">${esc(t('cloud.status.never'))}</span>`
            : `<span class="cloud-status cloud-status-${esc(Object.prototype.hasOwnProperty.call(Omnia.cloud.labels.STATUS, status) ? status : 'other')}">${esc(ui().label(Omnia.cloud.labels.STATUS, status))}</span>`;
        const paused = a.enabled === false ? ` <span class="cloud-badge">${esc(t('cloud.status.paused'))}</span>` : '';
        const error = a.last_error ? `<div class="cloud-error-text">${esc(ui().errorText(a.last_error))}</div>` : '';
        return `${known}${paused}${error}`;
    }

    function countButton(a, key, tab) {
        const n = count(a, key);
        if (!n) return '<span class="vuln-muted">0</span>';
        const cls = key === 'findings_open' ? 'vuln-link cloud-count-bad' : 'vuln-link';
        return `<button type="button" class="${cls}" data-on-click="Omnia.cloud.view.openFor" data-args="${esc(JSON.stringify([tab, Number(a.id)]))}">${Number(n)}</button>`;
    }

    function actions(a) {
        const id = Number(a.id);
        const busy = state.busy[id] ? 'disabled' : '';
        const args = esc(JSON.stringify([id]));
        return `<div class="cloud-actions">
            <button type="button" class="btn" ${busy} data-on-click="Omnia.cloud.accounts.test" data-args="${args}">${esc(t('cloud.action.test'))}</button>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.cloud.accounts.sync" data-args="${args}">${esc(t('cloud.action.sync'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.cloud.accounts.edit" data-args="${args}">${esc(t('cloud.action.edit'))}</button>
            <button type="button" class="btn danger" ${busy} data-on-click="Omnia.cloud.accounts.remove" data-args="${args}">${esc(t('cloud.action.delete'))}</button>
        </div>`;
    }

    function row(a) {
        const missingKey = a.credentials_set === false ? `<div class="cloud-error-text">${esc(t('cloud.account.no_key'))}</div>` : '';
        return `<tr>
            <td>${ui().providerBadge(a.provider)}</td>
            <td><strong>${esc(a.name || '—')}</strong>${missingKey}</td>
            <td>${statusCell(a)}</td>
            <td>${esc(ui().when(a.last_sync_at))}</td>
            <td>${countButton(a, 'resources', 'inventory')}</td>
            <td>${countButton(a, 'findings_open', 'findings')}</td>
            <td>${countButton(a, 'not_checked', 'findings')}</td>
            <td>${actions(a)}</td>
        </tr>`;
    }

    function tableHtml() {
        if (!view().isLoaded()) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        const list = view().accounts();
        if (!list.length) return `<p class="vuln-muted">${esc(t('cloud.accounts.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        return `<div class="vuln-table-wrap"><table class="vuln-table cloud-table"><thead><tr>${head}</tr></thead>
            <tbody>${list.map(row).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.body) return;
        state.body.innerHTML = `
            <div class="cloud-toolbar">
                <span class="vuln-muted">${esc(t('cloud.accounts.help'))}</span>
                <span class="cloud-toolbar-actions">
                    <button type="button" class="btn primary" data-on-click="Omnia.cloud.form.open">${esc(t('cloud.action.add'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.cloud.view.reload">${esc(t('cloud.refresh'))}</button>
                </span>
            </div>
            <div id="cloud-form-slot"></div>
            <div id="cloud-accounts-table">${tableHtml()}</div>`;
    }

    function refreshTable() {
        const table = state.body && state.body.querySelector('#cloud-accounts-table');
        if (table) table.innerHTML = tableHtml();
    }

    function mount(body) {
        state.body = body;
        render();
        Omnia.cloud.form.mountInto(body.querySelector('#cloud-form-slot'));
    }

    async function withBusy(id, work) {
        const n = Number(id);
        if (!view().accountById(n) || state.busy[n]) return;
        state.busy[n] = true;
        refreshTable();
        try {
            await work(n);
        } finally {
            delete state.busy[n];
            refreshTable();
        }
    }

    function test(id) {
        return withBusy(id, async n => {
            try {
                const res = await Omnia.api.post(`/api/cloud/accounts/${n}/test`, {}, { withStatus: true });
                if (res.ok) ui().toast(t('cloud.toast.test_ok'), 'success');
                else if (res.status !== 403) ui().toast(t('cloud.toast.test_failed', { reason: ui().refusalText(res.data, t('cloud.toast.failed')) }), 'error');
            } catch (e) {
                console.debug('Cloud key test failed', e);
                ui().toast(t('cloud.toast.failed'), 'error');
            }
        });
    }

    function sync(id) {
        return withBusy(id, async n => {
            try {
                const res = await Omnia.api.post(`/api/cloud/accounts/${n}/sync`, {}, { withStatus: true });
                if (res.ok) ui().toast(t('cloud.toast.sync_started'), 'info');
                else if (res.status === 409) ui().toast(ui().refusalText(res.data, t('cloud.toast.sync_running')), 'warning');
                else if (res.status !== 403) ui().toast(t('cloud.toast.failed'), 'error');
            } catch (e) {
                console.debug('Cloud sync not started', e);
                ui().toast(t('cloud.toast.failed'), 'error');
            }
        });
    }

    function edit(id) {
        if (!view().accountById(id)) return;
        Omnia.cloud.form.open(Number(id));
    }

    async function remove(id) {
        const account = view().accountById(id);
        if (!account || typeof window.showConfirmDialog !== 'function') return;
        const ok = await window.showConfirmDialog({
            title: t('cloud.delete.title'),
            message: t('cloud.delete.message', { name: String(account.name || '') }),
            variant: 'danger'
        });
        if (!ok) return;
        await withBusy(id, async n => {
            try {
                const res = await Omnia.api.delete(`/api/cloud/accounts/${n}`, undefined, { withStatus: true });
                if (res.ok) ui().toast(t('cloud.toast.deleted'), 'success');
                else if (res.status !== 403) ui().toast(t('cloud.toast.failed'), 'error');
            } catch (e) {
                console.debug('Cloud account not deleted', e);
                ui().toast(t('cloud.toast.failed'), 'error');
            }
        });
        await view().reload();
    }

    Omnia.cloud = Omnia.cloud || {};
    Omnia.cloud.accounts = { mount, refresh: refreshTable, test, sync, edit, remove };
})(window);
