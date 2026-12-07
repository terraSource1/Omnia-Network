// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia server inventory (session 20a-ssh): preparing a Linux server for the SSH inventory
// (Admin, part of views/ssh_hosts.js). Omnia's public key and its fingerprint, the field
// "Address the server sees Omnia from" (from= of the authorized_keys line: NAT, port forward,
// VPN or tunnel), the line and the ready-to-paste block per family that follow the field live
// (built and validated by the server, GET /api/host-inventory/ssh-key?from=), saved as the
// installation's default or for one server. Lives in its own slot: the list below re-renders
// while a collection runs without touching what is being typed here. Every value is escaped;
// the line and the block go into the page through .value / .textContent when they change.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const FAMILIES = [
        ['debian', 'ssh_inventory.prepare.family.debian'],
        ['rhel', 'ssh_inventory.prepare.family.rhel'],
        ['alpine', 'ssh_inventory.prepare.family.alpine']
    ];
    const LIVE_DELAY_MS = 300;

    const state = { open: false, status: 'idle', key: null, from: '', fromError: '', family: 'debian', host: null, saving: false };
    let liveTimer = null;
    let asked = 0;

    const A = () => Omnia.hostInventory.api;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    const args = values => escapeHTML(JSON.stringify(values));

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function slot() {
        return Omnia.hostInventory.ssh && Omnia.hostInventory.ssh.prepareSlot();
    }

    function copyButton(id) {
        return `<button type="button" class="btn" data-on-click="Omnia.hostInventory.ssh.copy" data-args="${args([id])}">${esc(t('ssh_inventory.key.copy'))}</button>`;
    }

    function block() {
        const blocks = (state.key && state.key.prepare) || {};
        return state.fromError ? '' : blocks[state.family] || '';
    }

    function line() {
        return state.fromError || !state.key ? '' : state.key.authorizedKeysLine;
    }

    function familyButtons() {
        return FAMILIES.map(([code, label]) => {
            const on = state.family === code;
            return `<button type="button" class="btn hinv-family" aria-pressed="${on ? 'true' : 'false'}"
                data-on-click="Omnia.hostInventory.sshPrepare.setFamily" data-args="${args([code])}">${esc(t(label))}</button>`;
        }).join('');
    }

    function html() {
        if (state.status === 'error') return `<p class="endpoint-bad" role="alert">${esc(t('ssh_inventory.key.error'))}</p>`;
        if (state.status !== 'ok' || !state.key) return `<p>${esc(t('loading'))}</p>`;
        const k = state.key;
        const forHost = state.host ? `<p><strong>${esc(t('ssh_inventory.prepare.for_host', { name: state.host.name || state.host.address }))}</strong></p>` : '';
        const saveHost = state.host ? `<button type="button" class="btn" data-on-click="Omnia.hostInventory.sshPrepare.saveForHost">${esc(t('ssh_inventory.from.save_host'))}</button>` : '';
        return `<div class="endpoint-code-box hinv-key-box" id="ssh-inv-prepare">
                <div class="endpoint-section-head">
                    <h4>${esc(t('ssh_inventory.prepare.title'))}</h4>
                    <button type="button" class="btn" data-on-click="Omnia.hostInventory.sshPrepare.close">${esc(t('ssh_inventory.prepare.close'))}</button>
                </div>
                ${forHost}
                <p>${esc(t('ssh_inventory.key.intro'))}</p>
                <label class="hinv-copy-row"><span>${esc(t('ssh_inventory.key.public'))}</span>
                    <input type="text" id="ssh-inv-public-key" class="hinv-copy-value" readonly autocomplete="off" spellcheck="false" value="${esc(k.publicKey)}">
                    ${copyButton('ssh-inv-public-key')}</label>
                <p>${esc(t('ssh_inventory.key.fingerprint'))} <code class="endpoint-code" id="ssh-inv-own-fingerprint">${esc(k.fingerprint)}</code></p>
                <label class="hinv-copy-row"><span>${esc(t('ssh_inventory.from.label'))}</span>
                    <input type="text" id="ssh-inv-from" class="hinv-copy-value" maxlength="512" autocomplete="off" spellcheck="false" value="${esc(state.from)}"
                        aria-describedby="ssh-inv-from-hint ssh-inv-from-error" data-on-input="Omnia.hostInventory.sshPrepare.fromChanged" data-args="${args(['$value'])}">
                    <button type="button" class="btn" data-on-click="Omnia.hostInventory.sshPrepare.saveDefault">${esc(t('ssh_inventory.from.save_default'))}</button>
                    ${saveHost}</label>
                <p class="endpoint-muted" id="ssh-inv-from-hint">${esc(t('ssh_inventory.from.hint', { detected: k.detectedIp || '—' }))}</p>
                <p class="endpoint-bad" id="ssh-inv-from-error" role="alert">${esc(state.fromError)}</p>
                <label class="hinv-copy-row"><span>${esc(t('ssh_inventory.key.authorized_line'))}</span>
                    <input type="text" id="ssh-inv-authorized-line" class="hinv-copy-value" readonly autocomplete="off" spellcheck="false" value="${esc(line())}">
                    ${copyButton('ssh-inv-authorized-line')}</label>
                <p class="endpoint-muted">${esc(t('ssh_inventory.key.restrict_note'))}</p>
                <h5>${esc(t('ssh_inventory.prepare.block_title'))}</h5>
                <p class="endpoint-muted">${esc(t('ssh_inventory.prepare.block_intro', { account: k.account }))}</p>
                <div class="endpoint-actions" role="group" aria-label="${esc(t('ssh_inventory.prepare.family'))}">${familyButtons()}</div>
                <pre class="hinv-prep-block" id="ssh-inv-prep-block" tabindex="0" aria-label="${esc(t('ssh_inventory.prepare.block_title'))}">${esc(block())}</pre>
                <div class="endpoint-actions">${copyButton('ssh-inv-prep-block')}</div>
                <p class="endpoint-muted">${esc(t('ssh_inventory.prepare.compare', { fingerprint: k.fingerprint, account: k.account }))}</p>
            </div>`;
    }

    function render() {
        const target = slot();
        if (target) target.innerHTML = state.open ? html() : '';
    }

    /// The line, the block and the error change in place: the field keeps its focus and caret.
    function patch() {
        const set = (id, prop, value) => {
            const el = document.getElementById(id);
            if (el) el[prop] = value;
        };
        set('ssh-inv-authorized-line', 'value', line());
        set('ssh-inv-prep-block', 'textContent', block());
        set('ssh-inv-from-error', 'textContent', state.fromError);
    }

    function fromErrorText(e) {
        return A().formErrorText(e && e.code);
    }

    /// Opens the panel, for the installation (no host) or for one server (its own address if set).
    async function open(host) {
        clearTimeout(liveTimer);
        Object.assign(state, { open: true, status: 'loading', key: null, fromError: '', host: host && host.id ? host : null });
        render();
        const own = state.host && state.host.from;
        const ticket = ++asked;
        try {
            const key = await A().loadSshKey(own || undefined);
            if (ticket !== asked) return;
            state.key = key;
            state.from = own || key.from;
            state.status = key.publicKey ? 'ok' : 'error';
        } catch (e) {
            console.debug('SSH inventory: key not loaded', e);
            if (ticket === asked) state.status = 'error';
        }
        render();
        const target = slot();
        if (target && target.scrollIntoView) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function close() {
        clearTimeout(liveTimer);
        asked++;
        Object.assign(state, { open: false, status: 'idle', key: null, host: null, fromError: '' });
        render();
    }

    function fromChanged(value) {
        state.from = String(value === null || value === undefined ? '' : value);
        clearTimeout(liveTimer);
        liveTimer = setTimeout(refresh, LIVE_DELAY_MS);
    }

    /// Asks the server for the line and the blocks of the typed address; an older answer that
    /// arrives late is dropped.
    async function refresh() {
        clearTimeout(liveTimer);
        if (!state.open || !state.key) return;
        const ticket = ++asked;
        const from = state.from;
        try {
            const key = await A().loadSshKey(from);
            if (ticket !== asked) return;
            state.key = key;
            state.fromError = '';
        } catch (e) {
            if (ticket !== asked) return;
            console.debug('SSH inventory: address refused', e);
            state.fromError = fromErrorText(e);
        }
        patch();
    }

    function setFamily(code) {
        if (!FAMILIES.some(([c]) => c === code)) return;
        state.family = code;
        render();
    }

    async function saveDefault() {
        if (state.saving || !state.open) return;
        state.saving = true;
        try {
            await A().saveFrom(state.from.trim());
            state.fromError = '';
            if (state.key) state.key.defaultFrom = state.from.trim();
            toast(t('ssh_inventory.from.saved'), 'success');
        } catch (e) {
            console.debug('SSH inventory: default address not saved', e);
            if (!e || e.status !== 403) state.fromError = fromErrorText(e);
        }
        state.saving = false;
        patch();
    }

    async function saveForHost() {
        const host = state.host;
        if (state.saving || !state.open || !host) return;
        state.saving = true;
        try {
            const from = state.from.trim();
            await A().saveSshHost(host.id, { ...host, password: '', from });
            host.from = from;
            state.fromError = '';
            toast(t('ssh_inventory.from.saved_host'), 'success');
            if (Omnia.hostInventory.ssh) await Omnia.hostInventory.ssh.load();
        } catch (e) {
            console.debug('SSH inventory: server address not saved', e);
            if (!e || e.status !== 403) state.fromError = fromErrorText(e);
        }
        state.saving = false;
        patch();
    }

    Omnia.hostInventory = Omnia.hostInventory || {};
    Omnia.hostInventory.sshPrepare = { open, close, fromChanged, refresh, setFamily, saveDefault, saveForHost, render, state };
})(window);
