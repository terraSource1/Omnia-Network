// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings → Autodifesa (session 19k, part D): the addresses banned after failed logins and the
// locked accounts, each with its unlock button, the form that locks an account by hand (wrong
// passwords never lock one, I6), and the integrity status under the integrity card (changed files,
// "Accept current files"). Routes (Admin only):
//   GET    /api/security/self-defense/bans                        {bans: [{ip, reason, since, until, firewall}]}
//   DELETE /api/security/self-defense/bans/:ip                    {status: "removed"}
//   GET    /api/security/self-defense/locked-accounts             {accounts: [{username, until}]} (until null: by hand)
//   POST   /api/security/self-defense/locked-accounts/:username   {status: "locked"}, 409 already_locked
//   DELETE /api/security/self-defense/locked-accounts/:username   {status: "removed"}
// Locking or unlocking an Administrator asks for the user's own password (Omnia.reauth, security
// test 2026-11-17, B15); the last unlocked Administrator cannot be locked (409 last_admin).
//   POST   /api/security/self-defense/integrity/accept            {status: "accepted"}
// Addresses, reasons, user names and paths come from the server (and from whoever attacked): all escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const L = () => Omnia.selfDefense.labels;
    const esc = (value) => L().esc(value);
    const BANS = '/api/security/self-defense/bans';
    const LOCKED = '/api/security/self-defense/locked-accounts';
    const ACCEPT = '/api/security/self-defense/integrity/accept';
    const STATUS_KEYS = {
        ok: 'self_defense.integrity.status_ok',
        changed: 'self_defense.integrity.status_changed',
        unknown: 'self_defense.integrity.status_unknown'
    };
    // null: loading; {missing}, {failed} or {rows}
    const state = { bans: null, accounts: null, busy: false };

    function args(list) {
        return esc(JSON.stringify(list));
    }

    function redraw() {
        if (Omnia.selfDefense.view) Omnia.selfDefense.view.render();
    }

    // ---- integrity, under its card ------------------------------------------------------------------

    function integrityHtml(data) {
        const status = Object.prototype.hasOwnProperty.call(STATUS_KEYS, data.status) ? data.status : 'unknown';
        const changed = Array.isArray(data.changed) ? data.changed : [];
        const files = changed.length ? `
            <p class="sd-hint">${esc(t('self_defense.integrity.changed_files', { count: changed.length }))}</p>
            <ul class="sd-paths">${changed.map(file => `<li><code>${esc(file)}</code></li>`).join('')}</ul>` : '';
        return `
            <div class="sd-integrity sd-integrity-${esc(status)}">
                <p><span class="sd-badge sd-badge-${esc(status)}">${esc(t(STATUS_KEYS[status]))}</span></p>
                <p class="sd-hint">${esc(t('self_defense.integrity.checked_at', { time: data.checked_at ? L().formatTime(data.checked_at) : t('self_defense.never') }))}</p>
                <p class="sd-hint">${esc(t('self_defense.integrity.baseline_at', { time: data.baseline_at ? L().formatTime(data.baseline_at) : t('self_defense.never') }))}</p>
                ${files}
                <div class="sd-actions">
                    <button type="button" class="btn" ${state.busy ? 'disabled' : ''}
                            data-on-click="Omnia.selfDefense.lists.acceptIntegrity">${esc(t('self_defense.integrity.accept'))}</button>
                </div>
                <p class="sd-help">${esc(t('self_defense.integrity.accept_help'))}</p>
            </div>`;
    }

    function sectionExtra(section, data) {
        return section === 'integrity' && data ? integrityHtml(data) : '';
    }

    // ---- bans and locked accounts -------------------------------------------------------------------

    function stateBody(entry, emptyKey, table) {
        if (!entry) return `<p class="sd-hint">${esc(t('self_defense.loading'))}</p>`;
        if (entry.missing) return `<p class="sd-hint sd-missing">${esc(t('self_defense.not_available'))}</p>`;
        if (entry.failed) return `<p class="sd-error" role="alert">${esc(t('self_defense.load_error'))}</p>`;
        return entry.rows.length ? table(entry.rows) : `<p class="sd-hint">${esc(t(emptyKey))}</p>`;
    }

    function bansTable(rows) {
        return `
            <div class="sd-table-wrap">
                <table class="sd-table">
                    <thead><tr>
                        <th>${esc(t('self_defense.bans.col_ip'))}</th>
                        <th>${esc(t('self_defense.bans.col_reason'))}</th>
                        <th>${esc(t('self_defense.bans.col_since'))}</th>
                        <th>${esc(t('self_defense.bans.col_until'))}</th>
                        <th>${esc(t('self_defense.bans.col_where'))}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${rows.map(ban => `
                        <tr>
                            <td><code>${esc(ban.ip)}</code></td>
                            <td>${esc(ban.reason)}</td>
                            <td>${esc(L().formatTime(ban.since))}</td>
                            <td>${esc(L().formatTime(ban.until))}</td>
                            <td>${esc(t(ban.firewall === true ? 'self_defense.bans.firewall' : 'self_defense.bans.omnia_only'))}</td>
                            <td><button type="button" class="btn" ${state.busy ? 'disabled' : ''}
                                        data-on-click="Omnia.selfDefense.lists.unban" data-args="${args([String(ban.ip)])}">${esc(t('self_defense.unlock'))}</button></td>
                        </tr>`).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    function accountsTable(rows) {
        return `
            <div class="sd-table-wrap">
                <table class="sd-table">
                    <thead><tr>
                        <th>${esc(t('self_defense.locked.col_user'))}</th>
                        <th>${esc(t('self_defense.locked.col_until'))}</th>
                        <th></th>
                    </tr></thead>
                    <tbody>${rows.map(account => `
                        <tr>
                            <td>${esc(account.username)}</td>
                            <td>${esc(account.until ? L().formatTime(account.until) : t('self_defense.locked.until_unlocked'))}</td>
                            <td><button type="button" class="btn" ${state.busy ? 'disabled' : ''}
                                        data-on-click="Omnia.selfDefense.lists.unlockAccount" data-args="${args([String(account.username)])}">${esc(t('self_defense.unlock'))}</button></td>
                        </tr>`).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    function html() {
        return `
            <div class="settings-card sd-card" id="sd-card-blocked">
                <div class="settings-card-header">
                    <div>
                        <h3><span>⛔</span> ${esc(t('self_defense.blocked.title'))}</h3>
                        <p>${esc(t('self_defense.blocked.intro'))}</p>
                    </div>
                    <button type="button" class="btn" data-on-click="Omnia.selfDefense.lists.reload">${esc(t('self_defense.refresh'))}</button>
                </div>
                <h4>${esc(t('self_defense.bans.title'))}</h4>
                ${stateBody(state.bans, 'self_defense.bans.empty', bansTable)}
                <h4>${esc(t('self_defense.locked.title'))}</h4>
                ${stateBody(state.accounts, 'self_defense.locked.empty', accountsTable)}
                <div class="sd-lock-form">
                    <label for="sd-lock-username">${esc(t('self_defense.locked.lock_label'))}</label>
                    <input type="text" id="sd-lock-username" maxlength="120" autocomplete="off" spellcheck="false"
                           placeholder="${esc(t('self_defense.locked.lock_placeholder'))}">
                    <button type="button" class="btn" ${state.busy ? 'disabled' : ''}
                            data-on-click="Omnia.selfDefense.lists.lockAccount">${esc(t('self_defense.locked.lock'))}</button>
                    <p class="sd-hint">${esc(t('self_defense.locked.lock_help'))}</p>
                </div>
            </div>`;
    }

    // ---- loading and actions ------------------------------------------------------------------------

    async function fetchList(url, key) {
        try {
            const { ok, status, data } = await Omnia.api.get(url, { withStatus: true });
            if (!ok) return status === 404 ? { missing: true } : { failed: true };
            return { rows: data && Array.isArray(data[key]) ? data[key] : [] };
        } catch (e) {
            return { failed: true };
        }
    }

    async function load() {
        const [bans, accounts] = await Promise.all([fetchList(BANS, 'bans'), fetchList(LOCKED, 'accounts')]);
        state.bans = bans;
        state.accounts = accounts;
    }

    async function reload() {
        await load();
        redraw();
    }

    // The answer's error text: a refused re-authentication first, then the usual codes
    function refusalText(answer) {
        const key = Omnia.reauth ? Omnia.reauth.errorKey(answer) : '';
        return key ? t(key) : L().errorText(L().codeOf(answer.data));
    }

    // Sends the request; for an Administrator the server wants the user's own password first
    function send(method, url) {
        const call = (body) => Omnia.api[method](url, Object.keys(body).length ? body : (method === 'post' ? {} : undefined), { withStatus: true });
        return Omnia.reauth ? Omnia.reauth.withPassword(call) : call({});
    }

    async function remove(url, doneKey, params) {
        if (state.busy) return false;
        state.busy = true;
        redraw();
        let ok = false;
        try {
            const answer = await send('delete', url);
            ok = !!answer && answer.ok;
            if (ok) L().toast(t(doneKey, params));
            else if (answer) L().toast(refusalText(answer), 'error');
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
        }
        state.busy = false;
        await reload();
        return ok;
    }

    function unban(ip) {
        return remove(BANS + '/' + encodeURIComponent(String(ip)), 'self_defense.bans.removed', { ip: String(ip) });
    }

    function unlockAccount(username) {
        return remove(LOCKED + '/' + encodeURIComponent(String(username)), 'self_defense.locked.removed', { username: String(username) });
    }

    // An administrator locks an account by hand: its logins are refused, its sessions end
    async function lockAccount() {
        const field = document.getElementById('sd-lock-username');
        const username = field ? String(field.value || '').trim() : '';
        if (!username || state.busy) return false;
        state.busy = true;
        redraw();
        let ok = false;
        try {
            const answer = await send('post', LOCKED + '/' + encodeURIComponent(username));
            ok = !!answer && answer.ok;
            if (ok) L().toast(t('self_defense.locked.locked', { username }));
            else if (answer) L().toast(refusalText(answer), 'error');
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
        }
        state.busy = false;
        await reload();
        return ok;
    }

    async function acceptIntegrity() {
        if (state.busy) return false;
        const yes = typeof window.showConfirmDialog === 'function' ? await window.showConfirmDialog({
            title: t('self_defense.integrity.accept_title'),
            message: t('self_defense.integrity.accept_message'),
            confirmText: t('self_defense.integrity.accept'),
            variant: 'warning',
            icon: '🧬'
        }) : true;
        if (!yes) return false;
        state.busy = true;
        redraw();
        let ok = false;
        try {
            const answer = await Omnia.api.post(ACCEPT, {}, { withStatus: true });
            ok = answer.ok;
            if (ok) L().toast(t('self_defense.integrity.accepted'));
            else L().toast(L().errorText(answer.status === 404 ? 'not_available' : L().codeOf(answer.data)), 'error');
        } catch (e) {
            L().toast(t('self_defense.error.generic'), 'error');
        }
        state.busy = false;
        if (Omnia.selfDefense.view) await Omnia.selfDefense.view.reload();
        return ok;
    }

    Omnia.selfDefense = Omnia.selfDefense || {};
    Omnia.selfDefense.lists = { load, reload, html, sectionExtra, unban, unlockAccount, lockAccount, acceptIntegrity, state };
})(window);
