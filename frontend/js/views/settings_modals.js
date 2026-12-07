// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings Modals (Users & Standorte / Warehouses)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// File scope: only the explicit window.* assignments below are global.
(function() {
// a refusal or an error, in the kit's dialog (never the browser's alert)
function warn(message) {
    return window.showAlertDialog({ message, variant: 'warning' });
}

// Complete User Management Modal (Creation & Editing)
window.openUserModal = async function(existingUser = null) {
    const isEdit = existingUser !== null && existingUser.username !== undefined;
    // the password or role of an Administrator changes only with the editor's own password (server-checked)
    const guardedAdmin = isEdit && existingUser.role === 'Administrator';
    const modalArea = document.getElementById('modal-content-area');
    if (!modalArea) return;

    let warehouses = [];
    try {
        const resWh = await Omnia.api.get(`${API_URL}/api/warehouses`, { withStatus: true });
        if (resWh.ok) warehouses = resWh.data;
    } catch(e) {}

    let departments = [];
    try {
        const resDept = await Omnia.api.get(`${API_URL}/api/departments`, { withStatus: true });
        if (resDept.ok) departments = resDept.data;
    } catch(e) {}
    // only the departments stored in Omnia (GET /api/departments answers their names), plus the one the user already has
    departments = (Array.isArray(departments) ? departments : [])
        .map(d => ({ name: typeof d === 'string' ? d : (d && d.name) || '' }))
        .filter(d => d.name);
    const storedDept = isEdit ? (existingUser.assigned_department || '') : '';
    if (storedDept && !['Tutti', 'Alle'].includes(storedDept) && !departments.some(d => d.name === storedDept)) {
        departments = [...departments, { name: storedDept }];
    }

    // Areas the server lets the user reach (backend/src/areas.rs); Admin roles have all of them.
    // An account without a list has every area, so it starts with every box ticked.
    const defaultAreas = window.OMNIA_AREA_IDS || [];
    const storedAreas = (isEdit && Array.isArray(existingUser.allowed_areas)) ? existingUser.allowed_areas.filter(a => defaultAreas.includes(a)) : [];
    const checkedAreas = storedAreas.length > 0 ? storedAreas : defaultAreas;
    const areaBoxes = defaultAreas.map(area => `
        <label class="user-area-option">
            <input type="checkbox" name="usr-area" value="${escapeHTML(area)}" ${checkedAreas.includes(area) ? 'checked' : ''}>
            <span>${escapeHTML(t('login_i18n.area.' + area))}</span>
        </label>`).join('');

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-16px us-d-flex us-jc-space-between us-ai-center">
            <h2 class="us-m-0 us-fs-1_25rem us-fw-700 us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                <span>👤</span> ${isEdit 
                    ? t('settings.modals.edit_user', { username: escapeHTML(existingUser.username) }) 
                    : t('settings.modals.create_new_user')}
            </h2>
            <button type="button" class="btn btn-icon btn-ghost" data-on-click="closeModal" aria-label="${escapeHTML(t('settings.modals.cancel'))}">✕</button>
        </div>

        <form id="user-management-form">
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-14px">
                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${t('settings.modals.username')}
                    </label>
                    <input type="text" id="usr-name" value="${isEdit ? escapeHTML(existingUser.username) : ''}" required ${isEdit ? 'disabled' : ''} placeholder="${t('settings.modals.e_g_john_doe')}" class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem${isEdit ? ' us-bg-bg-slate-100' : ''}">
                </div>

                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${isEdit 
                            ? t('settings.modals.new_password_optional') 
                            : t('settings.modals.password')}
                    </label>
                    <input type="text" class="omnia-secret us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem" autocomplete="off" spellcheck="false" id="usr-pwd" placeholder="${isEdit 
                        ? t('settings.modals.leave_blank_keep_unchanged') 
                        : t('settings.modals.secure_password')}" ${isEdit ? '' : 'required'}>
                </div>

                ${guardedAdmin ? `
                <div class="form-group own-password-group">
                    <label for="usr-current-pwd">
                        🔑 ${escapeHTML(t('auth_hardening.current_password_label'))}
                    </label>
                    <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="usr-current-pwd">
                    <small>${escapeHTML(t('auth_hardening.current_password_hint'))}</small>
                </div>` : ''}

                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${t('settings.modals.role')}
                    </label>
                    <select id="usr-role" class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem us-bg-bg-white">
                        <option value="Administrator" ${isEdit && existingUser.role === 'Administrator' ? 'selected' : ''}>${escapeHTML(Omnia.settings.roleName('Administrator'))}</option>
                        <option value="IT Manager" ${isEdit && existingUser.role === 'IT Manager' ? 'selected' : ''}>${escapeHTML(Omnia.settings.roleName('IT Manager'))}</option>
                        <option value="Manager" ${isEdit && existingUser.role === 'Manager' ? 'selected' : ''}>${escapeHTML(Omnia.settings.roleName('Manager'))}</option>
                        <option value="Worker" ${isEdit && existingUser.role === 'Worker' ? 'selected' : (!isEdit ? 'selected' : '')}>${escapeHTML(Omnia.settings.roleName('Worker'))}</option>
                        <option value="Viewer" ${isEdit && existingUser.role === 'Viewer' ? 'selected' : ''}>${escapeHTML(Omnia.settings.roleName('Viewer'))}</option>
                    </select>
                </div>

                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${t('settings.modals.access_scope')}
                    </label>
                    <select id="usr-scope" class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem us-bg-bg-white">
                        <option value="Local" ${isEdit && existingUser.scope === 'Local' ? 'selected' : ''}>${t('settings.modals.assigned_location_only')}</option>
                        <option value="Global" ${isEdit && existingUser.scope === 'Global' ? 'selected' : ''}>${t('settings.modals.all_locations')}</option>
                    </select>
                </div>

                <div class="form-group us-grid-column-span-2">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${t('settings.modals.assigned_location')}
                    </label>
                    ${warehouses && warehouses.length > 0 ? `
                    <select id="usr-loc" required class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem us-bg-bg-white">
                        <option value="Global" ${isEdit && existingUser.assigned_location === 'Global' ? 'selected' : ''}>🌍 ${t('settings.modals.all_locations_alt')}</option>
                        ${warehouses.map(w => `<option value="${escapeHTML(w.city)}" ${isEdit && existingUser.assigned_location === w.city ? 'selected' : ''}>🏢 ${escapeHTML(w.name || w.city)} (${escapeHTML(w.city)})</option>`).join('')}
                    </select>` : `
                    <input type="text" id="usr-loc" class="panel-search-input" maxlength="120" autocomplete="off" spellcheck="false"
                        value="${isEdit ? escapeHTML(existingUser.assigned_location || '') : ''}" placeholder="${escapeHTML(t('settings.warehouse.e_g_central_warehouse'))}">`}
                </div>

                <div class="form-group us-grid-column-span-2">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_82rem us-mb-4px us-d-block">
                        ${t('settings.modals.allowed_departments_sectors')}
                    </label>
                    <select id="usr-dept" class="us-w-100pc us-p-9px-12px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_88rem us-bg-bg-white">
                        <option value="Tutti" ${!isEdit || existingUser.assigned_department === 'Tutti' || existingUser.assigned_department === 'Alle' ? 'selected' : ''}>
                            🌐 ${t('settings.modals.all_departments_full_access')}
                        </option>
                        ${departments.map(d => `
                            <option value="${escapeHTML(d.name)}" ${isEdit && existingUser.assigned_department === d.name ? 'selected' : ''}>
                                📁 ${escapeHTML(d.name)}
                            </option>
                        `).join('')}
                    </select>
                    <small class="us-c-fg-slate-500 us-fs-0_75rem us-mt-2px us-d-block">
                        ${t('settings.modals.select_specific_department_keep')}
                    </small>
                </div>

                <fieldset class="user-areas" id="usr-areas">
                    <legend>${escapeHTML(t('login_i18n.areas_label'))}</legend>
                    <div class="user-areas-grid">${areaBoxes}</div>
                    <small>${escapeHTML(t('login_i18n.areas_hint'))}</small>
                </fieldset>
                ${isEdit ? '' : `<p class="user-privacy-note">${escapeHTML(t('settings.modals.privacy_note'))}</p>`}
            </div>

            <div class="user-modal-buttons">
                <button type="button" class="btn" data-on-click="closeModal">
                    ${t('settings.modals.cancel')}
                </button>
                <button type="submit" class="btn btn-primary">
                    💾 ${isEdit 
                        ? t('settings.modals.save_changes') 
                        : t('settings.modals.create_user')}
                </button>
            </div>
        </form>
    `;

    document.getElementById('modal-overlay').style.display = 'flex';
    const usernameInput = document.getElementById('usr-name');
    Omnia.passwordPolicy.attach(document.getElementById('usr-pwd'), { username: () => usernameInput.value, usernameInput, optional: isEdit });

    document.getElementById('user-management-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const username = document.getElementById('usr-name').value.trim();
        const pwd = document.getElementById('usr-pwd').value;
        const role = document.getElementById('usr-role').value;
        const scope = document.getElementById('usr-scope').value;
        const location = document.getElementById('usr-loc').value.trim();
        const deptInput = document.getElementById('usr-dept').value.trim();
        const dept = deptInput || t('settings.modals.all');
        const areas = Array.from(document.querySelectorAll('#usr-areas input[name="usr-area"]:checked')).map(box => box.value);
        if (areas.length === 0) {
            await warn(t('login_i18n.areas_required'));
            return;
        }
        // a Local user below the admin level sees only their site: one is needed (as the server)
        const adminRole = role === 'Administrator' || role === 'IT Manager';
        if (scope === 'Local' && !adminRole && (!location || location.toLowerCase() === 'global')) {
            await warn(t('auth_hardening.site_required'));
            return;
        }

        const payload = {
            username: username,
            password: pwd,
            role: role,
            scope: scope,
            assigned_location: location,
            assigned_department: dept,
            allowed_areas: areas
        };
        const ownPwd = document.getElementById('usr-current-pwd');
        if (ownPwd && ownPwd.value) payload.current_password = ownPwd.value;

        try {
            const method = isEdit ? 'PUT' : 'POST';
            const url = isEdit ? `${API_URL}/api/users/${encodeURIComponent(username)}` : `${API_URL}/api/users`;

            const res = await Omnia.api[method.toLowerCase()](url, payload, { withStatus: true });

            if (res.ok) {
                closeModal();
                if (typeof window.showToast === 'function') {
                    window.showToast(t('settings.modals.user_saved_successfully', { username }), 'success');
                }
                window.loadUsersTable(userPaginationState.page || 1);
                // the user count on the Configurazione summary (session 4i)
                if (Omnia.settings.status) Omnia.settings.status.refresh('org');
            } else {
                const err = (res.data || {});
                await warn(Omnia.settings.userSaveErrorText(err));
            }
        } catch(err) {
            await warn(t('settings.modals.connection_server_failed'));
        }
    });
};

// User Table Logic & Server-side Pagination
const userPaginationState = {
    page: 1,
    limit: 25,
    search: '',
    location: '',
    total: 0,
    pages: 1
};

// Locked accounts (lower-case names): an Administrator locks an account by hand, wrong passwords
// never do (security test 2026-11-16, I6)
const LOCKED_ACCOUNTS_URL = '/api/security/self-defense/locked-accounts';

async function lockedAccountNames() {
    try {
        const res = await Omnia.api.get(`${API_URL}${LOCKED_ACCOUNTS_URL}`, { withStatus: true });
        const accounts = res.ok && res.data && Array.isArray(res.data.accounts) ? res.data.accounts : [];
        return new Set(accounts.map(a => String(a.username || '').toLowerCase()));
    } catch (e) {
        return new Set();
    }
}

function renderUsersTbody(users, locked = new Set()) {
    if (!users || users.length === 0) {
        return `<tr><td colspan="6" class="us-ta-center us-p-24px us-c-fg-slate-400">${t('settings.modals.no_users_found_matching')}</td></tr>`;
    }
    let tbody = '';
    // one's own account cannot be blocked or deleted (the server refuses it): no buttons on that row
    const me = String((typeof currentUser !== 'undefined' && currentUser && currentUser.username) || '').toLowerCase();
    users.forEach(u => {
        const isSelf = me !== '' && String(u.username || '').toLowerCase() === me;
        const isLocked = locked.has(String(u.username || '').toLowerCase());
        const lockBadge = isLocked ? ` <span class="us-bg-bg-red-100 us-c-fg-red-800 us-p-2px-6px us-r-6px us-fs-0_72rem us-fw-700">🔒 ${escapeHTML(t('settings.modals.locked_badge'))}</span>` : '';
        tbody += `
            <tr>
                <td><strong class="us-c-fg-slate-900">${escapeHTML(u.username)}</strong>${lockBadge}</td>
                <td><span class="us-bg-bg-sky-100 us-c-fg-sky-700 us-p-2px-8px us-r-6px us-fs-0_78rem us-fw-700">${escapeHTML(Omnia.settings.roleName(u.role))}</span></td>
                <td><span class="settings-scope-badge${u.scope === 'Global' ? ' is-global' : ''}">${escapeHTML(Omnia.settings.scopeLabel(u.scope))}</span></td>
                <td>📍 <strong>${escapeHTML(Omnia.settings.placeLabel(u.assigned_location))}</strong></td>
                <td>${escapeHTML((!u.assigned_department || u.assigned_department === 'Tutti' || u.assigned_department === 'Alle') ? t('settings.modals.all') : u.assigned_department)}</td>
                <td class="user-row-actions">
                    <button type="button" class="btn btn-sm" title="${t('settings.modals.edit')}" data-on-click="openUserModal" data-args="${escapeHTML(JSON.stringify([u]))}">✏️ ${t('settings.modals.edit')}</button>
                    ${isSelf ? '' : `<button type="button" class="btn btn-ghost btn-sm" title="${escapeHTML(t(isLocked ? 'settings.modals.unlock' : 'settings.modals.lock'))}" data-on-click="Omnia.settings.toggleUserLock" data-args="${escapeHTML(JSON.stringify([u.username, isLocked]))}">${isLocked ? '🔓' : '🔒'} ${escapeHTML(t(isLocked ? 'settings.modals.unlock' : 'settings.modals.lock'))}</button>
                    <button type="button" class="btn btn-danger btn-sm" title="${t('settings.modals.delete')}" data-on-click="deleteUser" data-args="${escapeHTML(JSON.stringify([u.username, u.role]))}">🗑️ ${t('settings.modals.delete')}</button>`}
                </td>
            </tr>
        `;
    });
    return tbody;
};

window.loadUsersTable = async function(page = 1) {
    userPaginationState.page = page;
    const tbodyEl = document.getElementById('users-table-tbody');
    const paginationEl = document.getElementById('users-pagination-bar');
    if (!tbodyEl) return;
    
    try {
        const query = new URLSearchParams({
            page: userPaginationState.page,
            limit: userPaginationState.limit,
            search: userPaginationState.search,
            location: userPaginationState.location
        });
        const [res, locked] = await Promise.all([
            Omnia.api.get(`${API_URL}/api/users?${query.toString()}`, { withStatus: true }),
            lockedAccountNames()
        ]);
        const data = res.data;
        const users = Array.isArray(data) ? data : (data.items || []);
        userPaginationState.total = data.total !== undefined ? data.total : users.length;
        userPaginationState.pages = data.pages !== undefined ? data.pages : 1;
        
        tbodyEl.innerHTML = renderUsersTbody(users, locked);
        // the pending invitations under the table (settings_user_invites.js), once per render of the tab
        const invites = document.getElementById('user-invites-tbody');
        if (invites && invites.getAttribute('data-loaded') === '0' && Omnia.settings.invites) Omnia.settings.invites.load();
        
        if (paginationEl) {
            const p = userPaginationState.page;
            const totalPages = userPaginationState.pages;
            const totalUsers = userPaginationState.total;
            paginationEl.innerHTML = `
                <span class="us-fs-0_82rem us-c-fg-slate-500 us-mr-8px">
                    ${t('settings.modals.page')} <strong>${p}</strong> ${t('settings.modals.text')} <strong>${escapeHTML(totalPages)}</strong> (${escapeHTML(totalUsers)} ${t('settings.modals.users')})
                </span>
                <button type="button" class="btn btn-sm" data-on-click="loadUsersTable" data-args="${escapeHTML(JSON.stringify([p - 1]))}"${p <= 1 ? ' disabled' : ''}>◀</button>
                <button type="button" class="btn btn-sm" data-on-click="loadUsersTable" data-args="${escapeHTML(JSON.stringify([p + 1]))}"${p >= totalPages ? ' disabled' : ''}>▶</button>
            `;
        }
    } catch(e) {
        tbodyEl.innerHTML = `<tr><td colspan="6" class="us-c-red us-ta-center">${t('settings.modals.error_loading_users')}</td></tr>`;
    }
};

let _userSearchTimer = null;
window.debounceUserSearch = function(val) {
    clearTimeout(_userSearchTimer);
    _userSearchTimer = setTimeout(() => {
        userPaginationState.search = val.trim();
        window.loadUsersTable(1);
    }, 250);
};

window.filterUsersByLocation = function(loc) {
    userPaginationState.location = loc;
    window.loadUsersTable(1);
};

// Lock / unlock button in the users table (data-on-click): a locked account cannot log in and its
// open sessions end, until an Administrator unlocks it
Omnia.settings = Omnia.settings || {};
Omnia.settings.toggleUserLock = toggleUserLock;
async function toggleUserLock(username, isLocked) {
    if (!isLocked) {
        const confirmed = await window.showConfirmDialog({
            title: t('settings.modals.lock_title'),
            message: t('settings.modals.lock_confirm', { username }),
            confirmText: t('settings.modals.lock'),
            cancelText: t('settings.modals.cancel'),
            variant: 'warning'
        });
        if (!confirmed) return;
    }
    const url = `${API_URL}${LOCKED_ACCOUNTS_URL}/${encodeURIComponent(username)}`;
    // an Administrator's account: the server asks for the user's own password first (B15)
    const send = (body) => isLocked
        ? Omnia.api.delete(url, Object.keys(body).length ? body : undefined, { withStatus: true })
        : Omnia.api.post(url, body, { withStatus: true });
    try {
        const res = await Omnia.reauth.withPassword(send);
        const refused = res && Omnia.reauth.errorKey(res);
        if (res && !res.ok) await warn(refused ? t(refused) : t('settings.modals.lock_error'));
    } catch (e) {
        await warn(t('settings.modals.network_error'));
    }
    window.loadUsersTable(userPaginationState.page);
}

// Delete button in the users table (data-on-click)
window.deleteUser = deleteUser;
async function deleteUser(username, role) {
    // an Administrator is deleted only with the caller's own password (server-checked)
    let body;
    if (role === 'Administrator') {
        const own = await Omnia.settings.askOwnPassword(username);
        if (own === null) return;
        body = { current_password: own };
    } else {
        const confirmed = await window.showConfirmDialog({
            title: t('settings.modals.delete_user'),
            message: t('settings.modals.you_sure_you_want', { username }),
            confirmText: t('settings.modals.delete'),
            cancelText: t('settings.modals.cancel'),
            variant: 'danger'
        });
        if (!confirmed) return;
    }

    try {
        const res = await Omnia.api.delete(`${API_URL}/api/users/${encodeURIComponent(username)}`, body, { withStatus: true });
        if (res.ok) {
            window.loadUsersTable(userPaginationState.page);
            if (Omnia.settings.status) Omnia.settings.status.refresh('org');
        } else {
            const id = res.data && res.data.detail;
            const known = ['last_admin', 'cannot_delete_self', 'current_password_required', 'current_password_wrong', 'session_required',
                'too_many_attempts', 'user_not_found', 'ambiguous_name'];
            await warn(known.includes(id) ? Omnia.settings.userSaveErrorText(res.data) : t('settings.modals.error_deleting_user'));
        }
    } catch(e) {
        await warn(t('settings.modals.network_error'));
    }
}
})();
