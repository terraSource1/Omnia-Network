// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings Modals: Standorte / Warehouses & Admin Authorization Gate
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// =========================================================================
// WAREHOUSE MODALS & MANAGEMENT ACTIONS
// =========================================================================

window.openWarehouseModal = function(existingWh = null) {
    const isEdit = existingWh !== null && existingWh.id !== undefined;
    const modalArea = document.getElementById('modal-content-area');
    modalArea.innerHTML = `
        <h2 class="us-mb-8px us-c-accent-color us-d-flex us-ai-center us-gap-8px">
            <span>🏢</span> ${isEdit 
                ? t('settings.warehouse.edit_rename_warehouse_location') 
                : t('settings.warehouse.add_new_warehouse_location')}
        </h2>
        <p class="us-c-fg-slate-500 us-fs-0_85rem us-mb-20px">
            ${isEdit 
                ? t('settings.warehouse.update_name_operational_details') 
                : t('settings.warehouse.enter_details_new_logistics')}
        </p>
        <form id="warehouse-form">
            <div class="us-d-grid us-gtc-1fr-1fr us-gap-12px">
                <div class="form-group us-grid-column-span-2">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_85rem us-mb-4px us-d-block">${t('settings.warehouse.warehouse_center_name')}</label>
                    <input type="text" id="wh-name" value="${isEdit ? escapeHTML(existingWh.name || '') : ''}" placeholder="${t('settings.warehouse.e_g_central_warehouse')}" required class="us-w-100pc us-p-10px us-r-8px us-b-1px-solid-ln-slate-300">
                </div>
                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_85rem us-mb-4px us-d-block">${t('settings.warehouse.city')}</label>
                    <input type="text" id="wh-city" value="${isEdit ? escapeHTML(existingWh.city || '') : ''}" placeholder="${t('settings.warehouse.e_g_frankfurt_milan')}" required class="us-w-100pc us-p-10px us-r-8px us-b-1px-solid-ln-slate-300">
                </div>
                <div class="form-group">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_85rem us-mb-4px us-d-block">${t('settings.warehouse.location_code')}</label>
                    <input type="text" id="wh-code" value="${isEdit ? escapeHTML(existingWh.code || '') : ''}" placeholder="${t('settings.warehouse.e_g_hub')}" required class="us-w-100pc us-p-10px us-r-8px us-b-1px-solid-ln-slate-300 us-tt-uppercase">
                </div>
                <div class="form-group us-grid-column-span-2">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_85rem us-mb-4px us-d-block">${t('settings.warehouse.address_location')}</label>
                    <input type="text" id="wh-address" value="${isEdit ? escapeHTML(existingWh.address || '') : ''}" placeholder="${t('settings.warehouse.e_g_industrial_ave')}" class="us-w-100pc us-p-10px us-r-8px us-b-1px-solid-ln-slate-300">
                </div>
                <div class="form-group us-grid-column-span-2">
                    <label class="us-fw-600 us-c-fg-slate-700 us-fs-0_85rem us-mb-4px us-d-block">${t('settings.warehouse.operational_notes')}</label>
                    <textarea id="wh-notes" placeholder="${t('settings.warehouse.notes_regarding_gates_docks')}" class="us-w-100pc us-h-60px us-p-10px us-r-8px us-b-1px-solid-ln-slate-300 us-resize-vertical">${isEdit ? escapeHTML(existingWh.notes || '') : ''}</textarea>
                </div>
            </div>
            <div class="us-d-flex us-gap-10px us-mt-20px">
                <button type="button" class="btn btn-block" data-on-click="closeModal">${t('settings.warehouse.cancel')}</button>
                <button type="submit" class="btn btn-primary btn-block">${isEdit 
                    ? t('settings.warehouse.save_warehouse_changes') 
                    : t('settings.warehouse.create_new_warehouse')}</button>
            </div>
        </form>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';

    document.getElementById('warehouse-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const payload = {
            name: document.getElementById('wh-name').value.trim(),
            city: document.getElementById('wh-city').value.trim(),
            code: document.getElementById('wh-code').value.trim().toUpperCase(),
            address: document.getElementById('wh-address').value.trim(),
            notes: document.getElementById('wh-notes').value.trim()
        };
        try {
            const url = isEdit ? `${API_URL}/api/warehouses/${existingWh.id}` : `${API_URL}/api/warehouses`;
            const method = isEdit ? 'PUT' : 'POST';
            const res = await Omnia.api[method.toLowerCase()](url, payload, { withStatus: true });
            if (res.ok) {
                closeModal();
                if (typeof updateTopbarSedeSwitcher === 'function') await updateTopbarSedeSwitcher();
                // Configurazione drawn again, still on Organizzazione
                Omnia.settings.redraw('org', 'settings', t('settings.warehouse.settings'));
                if (typeof window.showSystemNotification === 'function') {
                    window.showSystemNotification({
                        title: t('settings.warehouse.location_saved'),
                        desc: t('settings.warehouse.location_details_updated_successfully')
                    });
                }
            } else {
                const err = res.data;
                window.showAlertDialog({ message: (t('settings.warehouse.error_saving_warehouse')) + (err.detail || t('error')), variant: 'danger' });
            }
        } catch(err) {
            window.showAlertDialog({ message: t('settings.warehouse.connection_server_failed_while'), variant: 'danger' });
        }
    });
};

// Admin Password Protected Action Gate for Warehouse Edit and Delete
window.requestAdminAuthForWarehouse = function(action, wh) {
    const modalArea = document.getElementById('modal-content-area');
    const overlay = document.getElementById('modal-overlay');
    if (!modalArea || !overlay) return;

    const actionTitle = action === 'delete'
        ? t('settings.warehouse.delete_location_admin_security')
        : t('settings.warehouse.edit_location_admin_security');

    const actionDesc = action === 'delete'
        ? t('settings.warehouse.you_sure_you_want', { name: escapeHTML(wh.name), city: escapeHTML(wh.city) })
        : t('settings.warehouse.edit_location_parameters_confirm', { name: escapeHTML(wh.name) });

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-16px us-d-flex us-jc-space-between us-ai-center">
            <h3 class="us-m-0 us-fs-1_15rem us-fw-700 us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                <span>🔒</span> ${actionTitle}
            </h3>
            <button type="button" class="btn btn-icon btn-ghost" data-on-click="closeModal" aria-label="${t('close')}">✕</button>
        </div>
        <form id="admin-auth-wh-form" data-on-submit="submitAdminAuthWarehouse" data-args="${escapeHTML(JSON.stringify(["$event", String(action), wh.id]))}">
            <p class="us-m-0-0-16px-0 us-fs-0_88rem us-c-fg-slate-600 us-lh-1_4">
                ${actionDesc}
            </p>
            <div class="form-group us-mb-16px">
                <label class="us-fw-700 us-c-fg-slate-800 us-fs-0_84rem us-d-block us-mb-6px">
                    🔑 ${t('settings.warehouse.administrator_password')} *
                </label>
                <input type="text" class="omnia-secret us-w-100pc us-p-10px-12px us-b-1_5px-solid-ln-slate-300 us-r-6px us-fs-0_95rem us-outline-none us-box-sizing-border-box" autocomplete="off" spellcheck="false" id="admin-auth-pwd" required autofocus placeholder="${t('settings.warehouse.enter_login_password')}">
                <div id="admin-auth-error-msg" class="us-c-fg-red-600 us-fs-0_8rem us-mt-6px us-d-none"></div>
            </div>
            <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-14px">
                <button type="button" class="btn" data-on-click="closeModal">
                    ${t('settings.warehouse.cancel')}
                </button>
                <button type="submit" class="btn ${action === 'delete' ? 'btn-danger' : 'btn-primary'}">
                    ${action === 'delete' 
                        ? t('settings.warehouse.delete_permanently') 
                        : t('settings.warehouse.unlock_edit')}
                </button>
            </div>
        </form>
    `;
    overlay.style.display = 'flex';
};

window.submitAdminAuthWarehouse = async function(e, action, whId) {
    e.preventDefault();
    const pwdInput = document.getElementById('admin-auth-pwd');
    const errEl = document.getElementById('admin-auth-error-msg');
    const pwd = (pwdInput ? pwdInput.value : '').trim();
    if (!pwd) return;

    try {
        const username = (typeof currentUser !== 'undefined' && currentUser && currentUser.username) ? currentUser.username : '';
        const res = await Omnia.api.post(`${API_URL}/api/auth/verify-password`, { username, password: pwd }, { withStatus: true });
        if (!res.ok) {
            const errData = (res.data || {});
            if (errEl) {
                errEl.textContent = errData.detail || t('settings.warehouse.incorrect_password_access_denied');
                errEl.style.display = 'block';
            }
            return;
        }

        // Authentication success
        if (action === 'delete') {
            const delRes = await Omnia.api.delete(`${API_URL}/api/warehouses/${whId}`, undefined, { withStatus: true });
            if (delRes.ok) {
                closeModal();
                if (typeof updateTopbarSedeSwitcher === 'function') await updateTopbarSedeSwitcher();
                // Configurazione drawn again, still on Organizzazione
                Omnia.settings.redraw('org', 'settings', t('settings.warehouse.settings'));
                if (typeof window.showSystemNotification === 'function') {
                    window.showSystemNotification({
                        title: t('settings.warehouse.location_deleted'),
                        desc: t('settings.warehouse.location_was_successfully_deleted')
                    });
                }
            } else {
                window.showAlertDialog({ message: t('settings.warehouse.error_deleting_location'), variant: 'danger' });
            }
        } else if (action === 'edit') {
            closeModal();
            const resWh = await Omnia.api.get(`${API_URL}/api/warehouses`, { withStatus: true });
            let whData = null;
            if (resWh.ok) {
                const list = resWh.data;
                whData = list.find(w => w.id === whId);
            }
            window.openWarehouseModal(whData);
        }
    } catch(err) {
        if (errEl) {
            errEl.textContent = t('settings.warehouse.connection_error_server');
            errEl.style.display = 'block';
        }
    }
};

window.selectWarehouseAndOpenMonitor = function(city) {
    if (typeof window.switchActiveSede === 'function') {
        window.switchActiveSede(city);
    } else {
        window.activeSede = city;
        localStorage.setItem('omnia_active_sede', city);
    }
    loadView('monitor-struttura', t('settings.warehouse.infrastructure_monitor'));
};
