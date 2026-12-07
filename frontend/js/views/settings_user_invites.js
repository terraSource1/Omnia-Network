// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Configuration → Users & Roles: invitations of colleagues (session 4j).
// The Administrator picks a username and a role (Operator proposed) and gets a link valid once and
// for 48 h, with its QR code, to hand over however they like; the colleague chooses their own
// password and enrols the authenticator app on invite.html. Whoever opens the link first gets the
// account: the window says to hand it over only privately. Pending invitations are listed with
// "Renew" (new link, 48 h more, the old link stops working) and "Revoke"; those used in the last
// 30 days show when and from which address.
// Server: GET/POST /api/user-invites, POST /api/user-invites/:id/renew, DELETE /api/user-invites/:id
// (Admin; an Administrator invite needs the caller's own password, Omnia.reauth asks for it).
// The token is in the answer of create/renew only: the list never shows a link again.
// A private (home) installation says "family member" and has no sites to choose.
// API: Omnia.settings.invites = { renderCard(), load(), open(), revoke(id, username), renew(id, username), isPrivate() }
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function (window, document) {
    'use strict';

    const API = '/api/user-invites';
    const ROLES = ['Worker', 'Viewer', 'Manager', 'IT Manager', 'Administrator'];
    const DEFAULT_ROLE = 'Worker';
    const ERROR_KEYS = {
        invite_pending: 'user_invites.error.invite_pending',
        user_exists: 'user_invites.error.user_exists',
        invalid_username: 'user_invites.error.invalid_username',
        too_many_invites: 'user_invites.error.too_many_invites',
        site_required: 'user_invites.error.site_required'
    };
    // ASCII only, as the server and the setup take it (no look-alike letters)
    const USERNAME = /^[A-Za-z0-9._@-]{1,64}$/;
    const HOUR_MS = 3600 * 1000;

    function esc(value) {
        return window.escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    // a private (home) installation: "family member", no sites (setup_home.js knows the kind)
    function isPrivate() {
        return !!(Omnia.setupHome && typeof Omnia.setupHome.isPrivate === 'function' && Omnia.setupHome.isPrivate());
    }

    function scopeText(invite) {
        if (invite.scope === 'Local' && invite.assigned_location) return t('user_invites.scope_site_named', { site: invite.assigned_location });
        return t('user_invites.scope_global');
    }

    function roleName(role) {
        return Omnia.settings.roleName ? Omnia.settings.roleName(role) : role;
    }

    function errorText(res) {
        const reauth = Omnia.reauth && Omnia.reauth.errorKey(res);
        if (reauth) return t(reauth);
        const id = res && res.data && res.data.detail;
        return t(ERROR_KEYS[id] || 'user_invites.error.generic');
    }

    function untilText(expiresAt) {
        return new Date(Number(expiresAt) * 1000).toLocaleString(window.currentLang || undefined, { dateStyle: 'medium', timeStyle: 'short' });
    }

    function expiresText(invite) {
        const left = Number(invite.expires_at) * 1000 - Date.now();
        if (invite.expired || left <= 0) return { text: t('user_invites.expired'), cls: 'invite-badge-expired' };
        if (left < HOUR_MS) return { text: t('user_invites.expires_soon'), cls: 'invite-badge-soon' };
        // rounded up: a new invite says 48 hours, not 47
        return { text: t('user_invites.expires_in_hours', { hours: Math.ceil(left / HOUR_MS) }), cls: 'invite-badge-ok' };
    }

    // ---------------------------------------------------------------- pending list

    function renderCard() {
        return `
            <div class="settings-card user-invites-card">
                <h3 class="user-invites-title">✉️ ${esc(t('user_invites.pending_title'))}</h3>
                <div class="data-table-container">
                    <table class="data-table">
                        <thead>
                            <tr>
                                <th>${esc(t('user_invites.col_user'))}</th>
                                <th>${esc(t('user_invites.col_role'))}</th>
                                <th>${esc(t('user_invites.col_expires'))}</th>
                                <th class="user-invites-actions">${esc(t('user_invites.col_actions'))}</th>
                            </tr>
                        </thead>
                        <tbody id="user-invites-tbody" data-loaded="0"></tbody>
                    </table>
                </div>
            </div>`;
    }

    function usedRow(invite) {
        const used = t('user_invites.used_on', { date: untilText(invite.used_at), ip: invite.used_ip || '?' });
        return `<tr class="user-invite-used">
                <td><strong>${esc(invite.username)}</strong></td>
                <td>${esc(roleName(invite.role))}<small class="invite-scope-line">${esc(scopeText(invite))}</small></td>
                <td><span class="invite-badge invite-badge-used">${esc(used)}</span></td>
                <td class="user-invites-actions"></td>
            </tr>`;
    }

    function rowsHtml(items) {
        if (!items.length) return `<tr><td colspan="4" class="user-invites-empty">${esc(t('user_invites.pending_empty'))}</td></tr>`;
        return items.map(invite => {
            if (invite.used_at) return usedRow(invite);
            const expires = expiresText(invite);
            return `<tr>
                <td><strong>${esc(invite.username)}</strong></td>
                <td>${esc(roleName(invite.role))}<small class="invite-scope-line">${esc(scopeText(invite))}</small></td>
                <td><span class="invite-badge ${esc(expires.cls)}">${esc(expires.text)}</span></td>
                <td class="user-invites-actions">
                    <button type="button" class="btn btn-ghost btn-sm" data-on-click="Omnia.settings.invites.renew" data-args="${esc(JSON.stringify([invite.id, invite.username]))}">${esc(t('user_invites.renew'))}</button>
                    <button type="button" class="btn btn-danger btn-sm" data-on-click="Omnia.settings.invites.revoke" data-args="${esc(JSON.stringify([invite.id, invite.username]))}">${esc(t('user_invites.revoke'))}</button>
                </td>
            </tr>`;
        }).join('');
    }

    async function load() {
        const tbody = document.getElementById('user-invites-tbody');
        if (!tbody) return;
        try {
            const res = await Omnia.api.get(API, { withStatus: true });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            tbody.innerHTML = rowsHtml(Array.isArray(res.data && res.data.items) ? res.data.items : []);
        } catch (e) {
            tbody.innerHTML = `<tr><td colspan="4" class="user-invites-empty">${esc(t('user_invites.error.load'))}</td></tr>`;
        }
        tbody.setAttribute('data-loaded', '1');
    }

    // ---------------------------------------------------------------- the invite window

    function modal() {
        return document.getElementById('modal-content-area');
    }

    function showModal(html) {
        const area = modal();
        if (!area) return null;
        area.innerHTML = html;
        const overlay = document.getElementById('modal-overlay');
        if (overlay) overlay.style.display = 'flex';
        return area;
    }

    function header(title) {
        return `<div class="user-invite-head">
                <h2>✉️ ${esc(title)}</h2>
                <button type="button" class="btn btn-icon btn-ghost" data-on-click="closeModal" aria-label="${esc(t('user_invites.close'))}">✕</button>
            </div>`;
    }

    async function siteOptions() {
        try {
            const res = await Omnia.api.get('/api/warehouses', { withStatus: true });
            const sites = res.ok && Array.isArray(res.data) ? res.data : [];
            return sites.filter(w => w && w.city).map(w => ({ value: w.city, label: w.name ? `${w.name} (${w.city})` : w.city }));
        } catch (e) {
            return [];
        }
    }

    // "What they see": one site only when there are sites (a home install has none: everything)
    function scopeRow(sites, scope) {
        if (isPrivate()) return '<input type="hidden" id="invite-scope" value="Global">';
        const siteList = sites.map(s => `<option value="${esc(s.value)}">${esc(s.label)}</option>`).join('');
        return `<label for="invite-scope">${esc(t('user_invites.scope'))}</label>
                <select id="invite-scope">
                    <option value="Global"${scope === 'Global' ? ' selected' : ''}>${esc(t('user_invites.scope_global'))}</option>
                    <option value="Local"${scope === 'Local' ? ' selected' : ''}${sites.length ? '' : ' disabled'}>${esc(t('user_invites.scope_local'))}</option>
                </select>
                ${sites.length ? '' : `<small>${esc(t('user_invites.scope_local_none'))}</small>`}
                <div id="invite-site-row"${scope === 'Local' ? '' : ' hidden'}>
                    <label for="invite-site">${esc(t('user_invites.site'))}</label>
                    <select id="invite-site"><option value="">${esc(t('user_invites.site_choose'))}</option>${siteList}</select>
                </div>`;
    }

    async function open() {
        // the installation kind (GET /api/system/first-steps, read once per page by setup_home.js)
        if (Omnia.setupHome && typeof Omnia.setupHome.load === 'function') {
            try { await Omnia.setupHome.load(); } catch (e) { /* the company wording */ }
        }
        const sites = isPrivate() ? [] : await siteOptions();
        const scope = sites.length ? 'Local' : 'Global';
        const roleOptions = ROLES.map(r => `<option value="${esc(r)}"${r === DEFAULT_ROLE ? ' selected' : ''}>${esc(roleName(r))}</option>`).join('');
        const home = isPrivate();
        const area = showModal(`
            ${header(t(home ? 'user_invites.invite_button_private' : 'user_invites.invite_button'))}
            <p class="user-invite-intro">${esc(t(home ? 'user_invites.modal_intro_private' : 'user_invites.modal_intro'))}</p>
            <form id="user-invite-form" class="user-invite-form" autocomplete="off" novalidate>
                <label for="invite-username">${esc(t('user_invites.username'))}</label>
                <input type="text" id="invite-username" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false">
                <small>${esc(t('user_invites.username_hint'))}</small>
                <label for="invite-role">${esc(t('user_invites.role'))}</label>
                <select id="invite-role">${roleOptions}</select>
                <small>${esc(t('user_invites.role_hint'))}</small>
                ${scopeRow(sites, scope)}
                <p id="invite-form-error" class="user-invite-error" role="alert" hidden></p>
                <div class="user-invite-buttons">
                    <button type="button" class="btn" data-on-click="closeModal">${esc(t('user_invites.cancel'))}</button>
                    <button type="submit" class="btn btn-primary" id="invite-create">🔗 ${esc(t('user_invites.create'))}</button>
                </div>
            </form>`);
        if (!area) return;
        const scopeSelect = document.getElementById('invite-scope');
        const siteRow = document.getElementById('invite-site-row');
        if (siteRow) scopeSelect.addEventListener('change', () => { siteRow.hidden = scopeSelect.value !== 'Local'; });
        document.getElementById('user-invite-form').addEventListener('submit', submit);
        document.getElementById('invite-username').focus();
    }

    function formError(text) {
        const line = document.getElementById('invite-form-error');
        if (!line) return;
        line.textContent = text || '';
        line.hidden = !text;
    }

    function readForm() {
        const value = id => String((document.getElementById(id) || {}).value || '').trim();
        const scope = value('invite-scope');
        return {
            username: value('invite-username'),
            role: value('invite-role') || DEFAULT_ROLE,
            scope,
            assigned_location: scope === 'Local' ? value('invite-site') : '',
            origin: window.location.origin
        };
    }

    async function submit(event) {
        event.preventDefault();
        const payload = readForm();
        if (!USERNAME.test(payload.username)) return formError(t('user_invites.error.invalid_username'));
        const adminRole = payload.role === 'Administrator' || payload.role === 'IT Manager';
        if (payload.scope === 'Local' && !adminRole && !payload.assigned_location) return formError(t('user_invites.error.site_required'));
        const button = document.getElementById('invite-create');
        if (button) button.disabled = true;
        let res = null;
        try {
            // an Administrator invite: the server asks for the caller's own password first
            res = await Omnia.reauth.withPassword(body => Omnia.api.post(API, Object.assign({}, payload, body), { withStatus: true }));
        } catch (e) {
            res = { ok: false, status: 0, data: {} };
        }
        if (button) button.disabled = false;
        if (res === null) return;
        if (!res.ok) return formError(errorText(res));
        showLink(res.data);
        load();
    }

    // ---------------------------------------------------------------- the link

    function linkOf(created) {
        return created.link || `${window.location.origin}${created.link_path || ''}`;
    }

    function qrImage(svg) {
        if (!svg) return '';
        let src;
        try { src = `data:image/svg+xml;base64,${window.btoa(svg)}`; } catch (e) { return ''; }
        return `<figure class="user-invite-qr"><img src="${esc(src)}" alt="${esc(t('user_invites.qr_alt'))}">
                <figcaption>${esc(t('user_invites.qr_caption'))}</figcaption></figure>`;
    }

    function showLink(created, renewed) {
        const link = linkOf(created || {});
        const title = renewed ? 'user_invites.renewed_title' : 'user_invites.created_title';
        const area = showModal(`
            ${header(t(title, { username: created.username, role: roleName(created.role) }))}
            <div class="user-invite-result">
                ${qrImage(created.qr_svg)}
                <div class="user-invite-link">
                    <label for="invite-link">${esc(t('user_invites.link_label'))}</label>
                    <input type="text" id="invite-link" readonly value="${esc(link)}" spellcheck="false">
                    <p class="user-invite-warning" role="note">🔒 ${esc(t('user_invites.private_warning', { username: created.username }))}</p>
                    <p class="user-invite-note">⏱️ ${esc(t('user_invites.valid_note', { until: untilText(created.expires_at) }))}</p>
                    <p id="invite-copy-status" class="user-invite-status" role="status" hidden></p>
                </div>
            </div>
            <div class="user-invite-buttons">
                <button type="button" class="btn" data-on-click="closeModal">${esc(t('user_invites.close'))}</button>
                <button type="button" class="btn btn-primary" id="invite-copy">📋 ${esc(t('user_invites.copy'))}</button>
            </div>`);
        if (!area) return;
        const field = document.getElementById('invite-link');
        field.addEventListener('focus', () => field.select());
        document.getElementById('invite-copy').addEventListener('click', () => copyLink(field));
    }

    async function copyLink(field) {
        const status = document.getElementById('invite-copy-status');
        let copied = false;
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(field.value);
                copied = true;
            }
        } catch (e) { copied = false; }
        if (!copied) {
            // plain HTTP from another PC has no clipboard API: the selected text is copied instead
            field.focus();
            field.select();
            try { copied = document.execCommand('copy'); } catch (e) { copied = false; }
        }
        if (status) {
            status.textContent = t(copied ? 'user_invites.copied' : 'user_invites.copy_failed');
            status.hidden = false;
        }
    }

    // ---------------------------------------------------------------- renew and revoke

    async function renew(id, username) {
        const confirmed = await window.showConfirmDialog({
            title: t('user_invites.renew_title'),
            message: t('user_invites.renew_message', { username: username || '' }),
            confirmText: t('user_invites.renew'),
            cancelText: t('user_invites.cancel'),
            variant: 'warning'
        });
        if (!confirmed) return;
        let res = null;
        try {
            res = await Omnia.reauth.withPassword(body => Omnia.api.post(`${API}/${encodeURIComponent(id)}/renew`,
                Object.assign({ origin: window.location.origin }, body), { withStatus: true }));
        } catch (e) {
            res = { ok: false, status: 0, data: {} };
        }
        if (res === null) return;
        if (!res.ok) {
            await window.showAlertDialog({ message: errorText(res), variant: 'warning' });
        } else {
            showLink(res.data, true);
        }
        load();
    }

    async function revoke(id, username) {
        const confirmed = await window.showConfirmDialog({
            title: t('user_invites.revoke_title'),
            message: t('user_invites.revoke_message', { username }),
            confirmText: t('user_invites.revoke'),
            cancelText: t('user_invites.cancel'),
            variant: 'danger'
        });
        if (!confirmed) return;
        let res;
        try {
            res = await Omnia.api.delete(`${API}/${encodeURIComponent(id)}`, undefined, { withStatus: true });
        } catch (e) {
            res = { ok: false, status: 0, data: {} };
        }
        if (res.ok) {
            if (typeof window.showToast === 'function') window.showToast(t('user_invites.revoked'), 'success');
        } else {
            await window.showAlertDialog({ message: errorText(res), variant: 'warning' });
        }
        load();
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.invites = { renderCard, load, open, revoke, renew, isPrivate };
})(window, document);
