// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 19f): Linux servers read over SSH without installing anything
// (part of views/endpoint_view.js, next to the WinRM PCs). Admin only (the server enforces it
// too): the list with state and last collection, Omnia's public key to paste with its
// authorized_keys line and the preparation block (views/ssh_prepare.js, also per server with
// "Prepare"), "Test connection" with the host key fingerprint and "Accept" and a hint for each
// failure, the warning when a server's key changed, "Collect now", edit (views/ssh_host_form.js),
// remove and the schedule. Paths and field names live in views/host_inventory_api.js. Names, addresses,
// fingerprints and keys come from servers or Admins: everything is escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const COLUMNS = ['ssh_inventory.col.server', 'ssh_inventory.col.state', 'ssh_inventory.col.collected', 'ssh_inventory.col.host_key', 'ssh_inventory.col.actions'];
    const INTERVALS = [15, 30, 60, 360, 720, 1440];
    const PERF_INTERVALS = [1, 5, 10, 15, 30, 60];
    const KEY_STATE_KEYS = { pinned: 'ssh_inventory.key.state.pinned', unknown: 'ssh_inventory.key.state.unknown', changed: 'ssh_inventory.key.state.changed' };

    // while a collection runs ("Collect now" or the schedule) the list is read again every few
    // seconds; when it ends the server inventory below is reloaded too
    const POLL_MS = 4000;
    let pollTimer = null;

    const state = { slot: null, status: 'loading', hosts: [], settings: null, tests: new Map(), busy: new Set() };

    const A = () => Omnia.hostInventory.api;

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function hostById(id) {
        return state.hosts.find(h => h.id === Number(id));
    }

    // ---- parts -------------------------------------------------------------------------------------
    function renderSettings() {
        const s = state.settings;
        if (!s) return '';
        const env = s.envEnabled ? '' : `<p class="endpoint-warning" role="alert">${esc(t('ssh_inventory.settings.env_off'))}</p>`;
        const options = INTERVALS.map(m => `<option value="${esc(m)}" ${s.intervalMinutes === m ? 'selected' : ''}>${esc(t('ssh_inventory.settings.every', { minutes: m }))}</option>`).join('');
        const perfOptions = PERF_INTERVALS.map(m => `<option value="${esc(m)}" ${s.perfIntervalMinutes === m ? 'selected' : ''}>${esc(t('ssh_inventory.settings.every', { minutes: m }))}</option>`).join('');
        return `${env}<div class="endpoint-enrol">
                <label class="endpoint-toggle"><input type="checkbox" id="ssh-inv-enabled" ${s.enabled ? 'checked' : ''}> ${esc(t('ssh_inventory.settings.enabled'))}</label>
                <label>${esc(t('ssh_inventory.settings.interval'))} <select id="ssh-inv-interval">${options}</select></label>
                <label class="endpoint-toggle"><input type="checkbox" id="ssh-perf-enabled" ${s.perfEnabled ? 'checked' : ''}> ${esc(t('server_extras.perf.setting_enabled'))}</label>
                <label>${esc(t('server_extras.perf.setting_interval'))} <select id="ssh-perf-interval">${perfOptions}</select></label>
                <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.saveSettings">${esc(t('ssh_inventory.settings.save'))}</button>
            </div>`;
    }

    function renderKey() {
        return `<div class="endpoint-enrol">
                <button type="button" class="btn" data-on-click="Omnia.hostInventory.sshForm.open">${esc(t('ssh_inventory.add'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.showKey">${esc(t('ssh_inventory.key.show'))}</button>
            </div>`;
    }

    function stateCell(h) {
        const off = h.enabled ? '' : `${esc(t('ssh_inventory.state.disabled'))}<br>`;
        if (h.collecting) return `<td>${off}${esc(t('ssh_inventory.state.collecting'))}</td>`;
        if (h.lastError) return `<td class="endpoint-bad" role="alert">${off}${esc(A().errorText(h.lastError))}</td>`;
        if (!h.lastCollectedAt) return `<td>${off}${esc(t('ssh_inventory.state.never'))}</td>`;
        return `<td class="endpoint-ok">${off}${esc(t('ssh_inventory.state.ok'))}</td>`;
    }

    function keyCell(h) {
        if (!h.pinnedSha256) return `<td class="endpoint-warn">${esc(t('ssh_inventory.key.not_confirmed'))}</td>`;
        return `<td><code class="endpoint-code">${esc(h.pinnedSha256)}</code></td>`;
    }

    function actionsCell(h) {
        const busy = state.busy.has(h.id) ? 'disabled' : '';
        const a = args([h.id]);
        return `<td class="endpoint-actions">
            <button type="button" class="btn" ${busy} data-on-click="Omnia.hostInventory.ssh.test" data-args="${a}">${esc(t('ssh_inventory.action.test'))}</button>
            <button type="button" class="btn" ${busy || (h.pinnedSha256 ? '' : 'disabled')} data-on-click="Omnia.hostInventory.ssh.collect" data-args="${a}">${esc(t('ssh_inventory.action.collect'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.inventory" data-args="${a}">${esc(t('ssh_inventory.action.inventory'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.prepare" data-args="${a}">${esc(t('ssh_inventory.action.prepare'))}</button>
            <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.edit" data-args="${a}">${esc(t('ssh_inventory.action.edit'))}</button>
            <button type="button" class="btn btn-danger" data-on-click="Omnia.hostInventory.ssh.remove" data-args="${a}">${esc(t('ssh_inventory.action.remove'))}</button>
        </td>`;
    }

    /// What to check for a failed test (only the codes that have a hint).
    function hint(code) {
        const text = A().hintText(code);
        return text ? `<p class="endpoint-muted hinv-test-hint">${esc(text)}</p>` : '';
    }

    /// The key a test read, or the new key of a changed host: the fingerprint and "Accept".
    function keyRow(h) {
        const test = state.tests.get(h.id);
        const changed = h.lastError === 'host_key_changed' || (test && test.keyState === 'changed');
        const fingerprint = (test && test.fingerprint) || (changed ? h.pendingSha256 : '');
        if (!test && !changed) return '';
        const parts = [];
        if (changed) {
            parts.push(`<p class="endpoint-warning" role="alert"><strong>${esc(t('ssh_inventory.key.changed_title'))}</strong><br>${esc(t('ssh_inventory.key.changed_help'))}</p>`);
            if (h.pinnedSha256) parts.push(`<p>${esc(t('ssh_inventory.key.old'))} <code class="endpoint-code">${esc(h.pinnedSha256)}</code></p>`);
        } else if (test.error && !test.fingerprint) {
            parts.push(`<p class="endpoint-bad" role="alert">${esc(A().errorText(test.error))}</p>`);
            parts.push(hint(test.error));
        } else {
            // a key that is only not confirmed yet is said once, by its state
            const keyOnly = test.error === 'host_key_unknown';
            const ok = test.ok ? t('ssh_inventory.test.ok') : keyOnly ? '' : A().errorText(test.error);
            const line = [ok, t(KEY_STATE_KEYS[test.keyState])].filter(Boolean).join(' · ');
            parts.push(`<p class="${test.ok ? 'endpoint-ok' : keyOnly ? 'endpoint-warn' : 'endpoint-bad'}">${esc(line)}</p>`);
            if (!test.ok && !keyOnly) parts.push(hint(test.error));
        }
        if (fingerprint) {
            const accept = test && test.keyState === 'pinned' ? '' :
                `<button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.accept" data-args="${args([h.id, fingerprint])}">${esc(t('ssh_inventory.key.accept'))}</button>`;
            parts.push(`<p>${esc(t('ssh_inventory.key.presented'))} <code class="endpoint-code">${esc(fingerprint)}</code> ${accept}</p>
                <p class="endpoint-muted">${esc(t('ssh_inventory.key.compare_help'))}</p>`);
        }
        return `<tr class="hinv-key-row"><td colspan="${COLUMNS.length}">${parts.join('')}</td></tr>`;
    }

    function renderHosts() {
        if (!state.hosts.length) return `<p class="endpoint-muted">${esc(t('ssh_inventory.empty'))}</p>`;
        const head = COLUMNS.map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.hosts.map(h => `<tr class="${h.enabled ? '' : 'endpoint-dim'}">
                <td>${esc(h.name || h.address)}<br><small>${esc(h.address)}:${esc(h.port)} · ${esc(h.username)} · ${esc(t(h.auth === 'password' ? 'ssh_inventory.auth.password' : 'ssh_inventory.auth.key'))}</small></td>
                ${stateCell(h)}<td>${esc(A().when(h.lastCollectedAt))}</td>${keyCell(h)}${actionsCell(h)}
            </tr>${keyRow(h)}`).join('');
        return `<div class="table-scroll"><table class="data-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function body() {
        if (!isAdmin() || state.status === 'forbidden') return `<p class="endpoint-muted">🔒 ${esc(t('ssh_inventory.admin_only'))}</p>`;
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status !== 'ok') return `<p class="endpoint-bad" role="alert">${esc(t('ssh_inventory.load_error'))}</p>`;
        return `${renderSettings()}${renderKey()}${renderHosts()}`;
    }

    /// The section is built once; only its body is re-rendered, so an open form or inventory stays.
    function render() {
        if (!state.slot) return;
        let target = state.slot.querySelector('#ssh-inv-body');
        if (!target) {
            state.slot.innerHTML = `
                <section class="glass-panel endpoint-section" id="ssh-inv-section">
                    <div class="endpoint-section-head">
                        <h3>🐧 ${esc(t('ssh_inventory.heading'))}</h3>
                        <button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.load">${esc(t('endpoint.refresh'))}</button>
                    </div>
                    <p class="endpoint-muted">${esc(t('ssh_inventory.intro'))}</p>
                    <div id="ssh-inv-form-slot"></div>
                    <div id="ssh-inv-prepare-slot"></div>
                    <div id="ssh-inv-body" aria-live="polite"></div>
                    <div id="ssh-inv-detail-slot"></div>
                </section>`;
            target = state.slot.querySelector('#ssh-inv-body');
        }
        target.innerHTML = body();
    }

    // ---- actions -----------------------------------------------------------------------------------
    async function load() {
        if (!isAdmin()) {
            render();
            return;
        }
        const wasCollecting = state.hosts.some(h => h.collecting);
        const res = await A().loadSshHosts().catch(() => ({ status: 'error' }));
        state.status = res.status;
        state.hosts = res.hosts || [];
        state.settings = res.settings || null;
        render();
        // the tab counter of the Endpoint page (session 4m)
        if (Omnia.endpoint && Omnia.endpoint.page && typeof Omnia.endpoint.page.changed === 'function') Omnia.endpoint.page.changed();
        schedulePoll(wasCollecting);
    }

    function schedulePoll(wasCollecting) {
        clearTimeout(pollTimer);
        pollTimer = null;
        const collecting = state.hosts.some(h => h.collecting);
        // the server inventory list is no longer on the Endpoint page (session 4m): reload it only where it shows
        const list = Omnia.hostInventory.list;
        if (wasCollecting && !collecting && list && list.state && list.state.slot && list.state.slot.isConnected) list.load();
        if (collecting && state.slot && state.slot.isConnected) pollTimer = setTimeout(load, POLL_MS);
    }

    async function act(id, task) {
        if (!isAdmin() || state.busy.has(id)) return;
        state.busy.add(id);
        render();
        try {
            await task();
        } catch (e) {
            console.debug('SSH inventory: request failed', e);
            if (!e || e.status !== 403) toast(A().isKnownError(e && e.code) ? A().errorText(e.code) : t('ssh_inventory.action_error'), 'error');
        }
        state.busy.delete(id);
        await load();
    }

    function test(id) {
        return act(Number(id), async () => {
            state.tests.set(Number(id), await A().testSshHost(id));
        });
    }

    async function accept(id, fingerprint) {
        if (!isAdmin() || !fingerprint) return;
        const ok = await window.showConfirmDialog({ message: t('ssh_inventory.key.accept_confirm', { fingerprint: String(fingerprint) }) });
        if (!ok) return;
        return act(Number(id), async () => {
            await A().acceptKey(id, fingerprint);
            state.tests.delete(Number(id));
            toast(t('ssh_inventory.key.accepted'), 'success');
        });
    }

    function collect(id) {
        return act(Number(id), async () => {
            const r = await A().collectNow(id);
            if (r && r.error) toast(A().errorText(r.error), 'error');
            else toast(t('ssh_inventory.collect.started'), 'success');
        });
    }

    async function remove(id) {
        if (!(await window.showConfirmDialog({ message: t('ssh_inventory.remove_confirm'), variant: 'danger' }))) return;
        return act(Number(id), async () => {
            await A().removeSshHost(id);
            state.tests.delete(Number(id));
        });
    }

    function edit(id) {
        if (Omnia.hostInventory.sshForm) Omnia.hostInventory.sshForm.open(hostById(id));
    }

    function inventory(id) {
        const h = hostById(id);
        const slot = state.slot && state.slot.querySelector('#ssh-inv-detail-slot');
        return h && slot && Omnia.hostInventory.detail ? Omnia.hostInventory.detail.open(slot, 'ssh', h.id, h.name || h.address) : undefined;
    }

    /// Omnia's key and the preparation for any server (the installation's address).
    function showKey() {
        return Omnia.hostInventory.sshPrepare ? Omnia.hostInventory.sshPrepare.open() : undefined;
    }

    /// The same for one server: its own address the server sees Omnia from, if set.
    function prepare(id) {
        const h = hostById(id);
        return h && Omnia.hostInventory.sshPrepare ? Omnia.hostInventory.sshPrepare.open(h) : undefined;
    }

    async function copy(elementId) {
        const el = document.getElementById(String(elementId));
        if (!el) return;
        // a field copies its value, the preparation block (<pre>) its text
        const text = typeof el.value === 'string' && el.value !== '' ? el.value : el.textContent;
        try {
            await navigator.clipboard.writeText(text);
            toast(t('ssh_inventory.key.copied'), 'success');
        } catch (e) {
            if (typeof el.select === 'function') el.select();
            toast(t('ssh_inventory.key.copy_failed'), 'warning');
        }
    }

    async function saveSettings() {
        if (!isAdmin() || !state.slot) return;
        const enabled = state.slot.querySelector('#ssh-inv-enabled');
        const interval = state.slot.querySelector('#ssh-inv-interval');
        try {
            const perfEnabled = state.slot.querySelector('#ssh-perf-enabled');
            const perfInterval = state.slot.querySelector('#ssh-perf-interval');
            const perf = perfEnabled && perfInterval ? { enabled: perfEnabled.checked, minutes: perfInterval.value } : null;
            await A().saveSettings(enabled && enabled.checked, interval && interval.value, perf);
            toast(t('ssh_inventory.settings.saved'), 'success');
        } catch (e) {
            console.debug('SSH inventory: settings not saved', e);
            if (!e || e.status !== 403) toast(t('ssh_inventory.settings.save_error'), 'error');
        }
        await load();
    }

    function mount(slot) {
        clearTimeout(pollTimer);
        pollTimer = null;
        Object.assign(state, { slot, status: 'loading', hosts: [], settings: null });
        slot.innerHTML = '';
        state.tests.clear();
        state.busy.clear();
        render();
        if (Omnia.hostInventory.sshPrepare) Omnia.hostInventory.sshPrepare.close();
        return load();
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.ssh = {
        mount, load, test, accept, collect, remove, edit, inventory, showKey, prepare, copy, saveSettings, state,
        formSlot: () => state.slot && state.slot.querySelector('#ssh-inv-form-slot'),
        prepareSlot: () => state.slot && state.slot.querySelector('#ssh-inv-prepare-slot')
    };
})(window);
