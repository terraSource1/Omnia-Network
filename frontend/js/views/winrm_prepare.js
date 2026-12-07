// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: "Prepare a PC" for the check without agent (Admin, session 20a-ssh).
// The panel offers the two PowerShell scripts (GET /api/winrm/prepare/<name>, served from
// backend/deploy/windows_vm/ and audited by the server) and the exact command to run in an elevated
// PowerShell, with -OmniaServer set to the address the PC sees Omnia from (prefilled from
// GET /api/winrm/prepare, editable, checked here: one IPv4/IPv6 address or network, nothing else
// reaches the command). Every value goes into HTML escaped; the command boxes are readonly textareas
// that wrap, so the whole command can be read (and typed on the PC when the clipboard is not available).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const BASE = '/api/winrm/prepare';
    const SETUP = 'setup_winrm_https.ps1';
    const UNDO = 'undo_winrm_https.ps1';
    // literal key table (the unused-key check reads keys as written)
    const ERROR_KEYS = { script_not_found: 'winrm.prepare.error.script_not_found' };
    const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

    const state = { open: false, address: '', loaded: false };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function slot() {
        return Omnia.endpoint.winrm && Omnia.endpoint.winrm.prepareSlot();
    }

    /** One IPv4/IPv6 address, optionally with a prefix (a network): the only text the command takes. */
    function validAddress(text) {
        const [ip, prefix, extra] = String(text || '').trim().split('/');
        if (!ip || extra !== undefined || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) return false;
        const v4 = IPV4.exec(ip);
        if (v4) return v4.slice(1).every(n => Number(n) <= 255) && (prefix === undefined || Number(prefix) <= 32);
        return validIpv6(ip) && (prefix === undefined || Number(prefix) <= 128);
    }

    /** Eight hex groups, or fewer around one "::". */
    function validIpv6(ip) {
        const halves = ip.split('::');
        if (halves.length > 2) return false;
        const groups = halves.flatMap(half => (half === '' ? [] : half.split(':')));
        if (!groups.every(g => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
        return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
    }

    /** The command for an elevated PowerShell; the script is where the browser saves it. */
    function command(script, address) {
        const run = `powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\${script}"`;
        return address === undefined ? run : `${run} -OmniaServer ${address}`;
    }

    function setupCommand() {
        const address = state.address.trim();
        return validAddress(address) ? command(SETUP, address) : '';
    }

    function html() {
        const valid = validAddress(state.address);
        const setup = setupCommand();
        const copyLabel = esc(t('winrm.prepare.copy'));
        return `
            <section class="glass-panel endpoint-form winrm-prepare" aria-labelledby="winrm-prepare-title">
                <h4 id="winrm-prepare-title">${esc(t('winrm.prepare.title'))}</h4>
                <ul class="endpoint-warning winrm-prepare-warnings" role="note">
                    <li>${esc(t('winrm.prepare.warn_test'))}</li>
                    <li>${esc(t('winrm.prepare.warn_admin'))}</li>
                    <li>${esc(t('winrm.prepare.warn_private'))}</li>
                </ul>
                <ol class="winrm-prepare-steps">
                    <li>${esc(t('winrm.prepare.step_download'))}
                        <div class="endpoint-actions">
                            <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmPrepare.download" data-args="${esc(JSON.stringify([SETUP]))}">⬇ ${esc(SETUP)}</button>
                            <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmPrepare.download" data-args="${esc(JSON.stringify([UNDO]))}">⬇ ${esc(UNDO)}</button>
                        </div>
                    </li>
                    <li>
                        <label class="winrm-prepare-address"><span>${esc(t('winrm.prepare.address'))}</span>
                            <input type="text" id="winrm-prepare-address" maxlength="64" autocomplete="off" spellcheck="false" value="${esc(state.address)}"
                                aria-describedby="winrm-prepare-address-hint winrm-prepare-address-error" data-on-input="Omnia.endpoint.winrmPrepare.setAddress" data-args='["$value"]'>
                        </label>
                        <small class="endpoint-muted" id="winrm-prepare-address-hint">${esc(t('winrm.prepare.address_hint'))}</small>
                        <p class="endpoint-bad" id="winrm-prepare-address-error" role="alert" ${valid ? 'hidden' : ''}>${esc(t('winrm.prepare.address_invalid'))}</p>
                    </li>
                    <li>${esc(t('winrm.prepare.step_run'))}
                        <div class="winrm-prepare-command">
                            <textarea id="winrm-prepare-command" rows="2" readonly autocomplete="off" spellcheck="false" aria-label="${esc(t('winrm.prepare.command_label'))}">${esc(setup)}</textarea>
                            <button type="button" class="btn" id="winrm-prepare-command-copy" data-on-click="Omnia.endpoint.winrmPrepare.copy" data-args='["winrm-prepare-command"]' ${setup ? '' : 'disabled'}>${copyLabel}</button>
                        </div>
                    </li>
                    <li>${esc(t('winrm.prepare.step_copy'))}</li>
                </ol>
                <h5>${esc(t('winrm.prepare.undo_title'))}</h5>
                <p class="endpoint-muted">${esc(t('winrm.prepare.undo_text'))}</p>
                <div class="winrm-prepare-command">
                    <textarea id="winrm-prepare-undo" rows="2" readonly autocomplete="off" spellcheck="false" aria-label="${esc(t('winrm.prepare.undo_command_label'))}">${esc(command(UNDO))}</textarea>
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmPrepare.copy" data-args='["winrm-prepare-undo"]'>${copyLabel}</button>
                </div>
                <div class="endpoint-actions">
                    <button type="button" class="btn" data-on-click="Omnia.endpoint.winrmPrepare.close">${esc(t('winrm.prepare.close'))}</button>
                </div>
            </section>`;
    }

    /** Draws the panel again if it is open (the hosts list re-renders its whole section). */
    function redraw() {
        const target = slot();
        if (!target) return;
        target.innerHTML = state.open && isAdmin() ? html() : '';
    }

    async function open() {
        if (!isAdmin()) return;
        if (Omnia.endpoint.winrmForm) Omnia.endpoint.winrmForm.close();
        state.open = true;
        if (!state.loaded) {
            const info = await Omnia.api.get(BASE, { orNull: true }).catch(() => null);
            state.loaded = !!info;
            if (info && typeof info.omnia_address === 'string' && !state.address) state.address = info.omnia_address;
        }
        redraw();
        const field = document.getElementById('winrm-prepare-address');
        if (field) field.focus();
    }

    function close() {
        state.open = false;
        redraw();
    }

    /** The address changed: the command follows it live (no re-render, the field keeps its focus). */
    function setAddress(value) {
        state.address = String(value === null || value === undefined ? '' : value);
        const valid = validAddress(state.address);
        const box = document.getElementById('winrm-prepare-command');
        const copyButton = document.getElementById('winrm-prepare-command-copy');
        const error = document.getElementById('winrm-prepare-address-error');
        if (box) box.value = setupCommand();
        if (copyButton) copyButton.disabled = !valid;
        if (error) error.hidden = valid;
    }

    async function copy(elementId) {
        const el = document.getElementById(String(elementId));
        if (!el || !el.value) return;
        try {
            await navigator.clipboard.writeText(el.value);
            toast(t('winrm.prepare.copied'), 'success');
        } catch (e) {
            if (typeof el.select === 'function') el.select();
            toast(t('winrm.prepare.copy_failed'), 'warning');
        }
    }

    async function download(name) {
        if (!isAdmin() || (name !== SETUP && name !== UNDO)) return;
        try {
            const res = await Omnia.api.raw(`${BASE}/${name}`);
            if (!res.ok) {
                const body = await res.json().catch(() => null);
                toast(t(ERROR_KEYS[body && body.detail] || 'winrm.prepare.download_failed'), 'error');
                return;
            }
            const url = URL.createObjectURL(await res.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = name;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
        } catch (e) {
            console.debug('WinRM prepare: script not downloaded', e);
            toast(t('winrm.prepare.download_failed'), 'error');
        }
    }

    Omnia.endpoint = Omnia.endpoint || {};
    Omnia.endpoint.winrmPrepare = { open, close, redraw, setAddress, copy, download, validAddress, command, state };
})(window);
