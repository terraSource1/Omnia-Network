// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings Sections (Warehouses, Network, AI, Users)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// Omnia Web Enterprise - Settings Sections (Warehouses, Network, AI, Users)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

// Shared state and helpers of the settings views live under Omnia.settings (first settings module loaded; window.Omnia comes from api_client.js)
Omnia.settings = Omnia.settings || {};
// The stored location codes 'Zentrale' (headquarters) and 'Global' (all locations) in the user's language; other locations are names.
Omnia.settings.placeLabel = function(value) {
    if (value === 'Zentrale') return t('settings.modals.headquarters');
    if (value === 'Global') return t('settings.modals.all_locations');
    return value;
};
// the role as the user reads it (the server keeps the English role names); before the language
// file arrives the stored name is shown
Omnia.settings.roleName = function(role) {
    const keys = { 'Administrator': 'role.name.administrator', 'IT Manager': 'role.name.it_manager',
        'Manager': 'role.name.manager', 'Worker': 'role.name.worker', 'Viewer': 'role.name.viewer' };
    const raw = String(role || '');
    const key = Object.prototype.hasOwnProperty.call(keys, raw) ? keys[raw] : '';
    return (key && typeof window.tOpt === 'function' && window.tOpt(key)) || raw;
};
// a user's access scope (Local / Global, as the server stores it) in words
Omnia.settings.scopeLabel = function(scope) {
    if (scope === 'Local') return t('settings.modals.assigned_location_only');
    return Omnia.settings.placeLabel(scope);
};

(function(window) {
    'use strict';

    // Network tab buttons: the tools live in other modules, so each call checks they are loaded
    window.settingsTestNetworkLatency = function() {
        if (typeof window.testNetworkConnections === 'function') window.testNetworkConnections();
    };
    window.settingsOpenAdvancedDiagnostics = function() {
        if (typeof window.openAdvancedDiagnosticsModal === 'function') window.openAdvancedDiagnosticsModal();
    };
    window.settingsOpenDisconnectionLogs = function() {
        if (typeof window.loadView === 'function') window.loadView('registro-disconnessioni', t('settings.sections.disconnection_logs'));
    };
    window.settingsOpenPrinterModal = function() {
        if (window.OmniaQuickTools && typeof window.OmniaQuickTools.openPrinterModal === 'function') window.OmniaQuickTools.openPrinterModal();
    };

    // Organizzazione › Sedi e reparti: the site cards and their departments (settings_sites.js)
    Omnia.settings.renderSettingsWarehousesTab = function(ctx) {
        const { canManageWarehouses, activeTab, warehousesGridHtml } = ctx;
        return `
            <div id="settings-tab-warehouses" class="settings-tab-pane ${activeTab === 'warehouses' ? 'active' : ''}">
                <div class="settings-card">
                    <div class="settings-card-header">
                        <div>
                            <h2>${t('settings.sections.locations_warehouse_centers')}</h2>
                            <p>${t('settings.sections.autonomous_management_corporate_sites')}</p>
                        </div>
                        ${canManageWarehouses ? `
                            <button type="button" class="btn btn-primary" data-on-click="openWarehouseModal">${t('settings.sections.add_warehouse')}</button>
                        ` : ''}
                    </div>
                    ${warehousesGridHtml}
                </div>
            </div>
        `;
    };

    // Avvisi e notifiche › Email (Telegram, webhook and the threat news have their own sections)
    Omnia.settings.renderSettingsNetworkTab = function(ctx) {
        const { activeTab } = ctx;
        return `
            <div id="settings-tab-network" class="settings-tab-pane ${activeTab === 'network' ? 'active' : ''}">
                <!-- Email Alerts & SMTP -->
                <div class="settings-card" id="email-alerts-settings-card">
                    <div class="settings-card-header">
                        <div>
                            <h3>
                                <span>📧</span> ${t('settings.sections.email_security_alerts_smtp')}
                            </h3>
                            <p>${t('settings.sections.configure_automated_email_security')}</p>
                        </div>
                        <span id="email-settings-status-badge" class="us-bg-bg-red-100 us-c-fg-red-600 us-b-1px-solid-ln-red-200 us-p-4px-10px us-r-6px us-fw-700 us-fs-0_8rem">
                            ${t('settings.sections.inactive')}
                        </span>
                    </div>
                    <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-10px us-p-16px us-mt-10px">
                        <!-- Attivazione Generale -->
                        <div class="us-d-flex us-ai-center us-jc-space-between us-bb-1px-solid-ln-slate-200 us-pb-12px us-mb-14px">
                            <label class="us-d-flex us-ai-center us-gap-8px us-fw-700 us-c-fg-slate-900 us-cur-pointer us-fs-0_9rem">
                                <input type="checkbox" id="email-alerts-enabled" data-on-change="updateEmailStatusBadge" class="us-w-18px us-h-18px us-accent-color-fg-green-600 us-cur-pointer">
                                <span>${t('settings.sections.enable_email_security_alerts')}</span>
                            </label>
                            <span class="us-fs-0_78rem us-c-fg-slate-500">${t('settings.sections.local_smtp_without_external')}</span>
                        </div>

                        <!-- Email Mittente e Destinatari -->
                        <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-280px-1fr us-gap-14px us-mb-14px">
                            <div>
                                <label class="us-fs-0_8rem us-fw-bold us-c-fg-slate-600 us-tt-uppercase us-d-block us-mb-4px">
                                    📤 ${t('settings.sections.sender_email')}
                                </label>
                                <input type="email" id="email-sender-email" data-on-input="updateEmailStatusBadge" placeholder="${t('settings.sections.e_g_omnia_alert')}" class="us-w-100pc us-p-8px-12px us-b-1px-solid-ln-slate-300 us-r-8px us-fs-0_88rem us-bg-bg-white">
                            </div>

                            <div>
                                <label class="us-fs-0_8rem us-fw-bold us-c-fg-slate-600 us-tt-uppercase us-d-block us-mb-4px">
                                    📥 ${t('settings.sections.recipient_emails')}
                                </label>
                                <input type="text" id="email-recipients-list" data-on-input="updateEmailStatusBadge" placeholder="${t('settings.sections.e_g_it_security')}" class="us-w-100pc us-p-8px-12px us-b-1px-solid-ln-slate-300 us-r-8px us-fs-0_88rem us-bg-bg-white">
                            </div>
                        </div>

                        <!-- Nome visualizzato e Livello Gravità -->
                        <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-280px-1fr us-gap-14px us-mb-14px">
                            <div>
                                <label class="us-fs-0_8rem us-fw-bold us-c-fg-slate-600 us-tt-uppercase us-d-block us-mb-4px">
                                    ${t('settings.sections.sender_display_name')}
                                </label>
                                <input type="text" id="email-sender-name" placeholder="Omnia-Network" class="us-w-100pc us-p-8px-12px us-b-1px-solid-ln-slate-300 us-r-8px us-fs-0_88rem us-bg-bg-white">
                            </div>

                            <div>
                                <label class="us-fs-0_8rem us-fw-bold us-c-fg-slate-600 us-tt-uppercase us-d-block us-mb-4px">
                                    ${t('settings.sections.minimum_severity_level')}
                                </label>
                                <select id="email-min-severity" class="us-w-100pc us-p-8px-12px us-b-1px-solid-ln-slate-300 us-r-8px us-fs-0_88rem us-bg-bg-white">
                                    <option value="LOW">${t('settings.sections.low_all_network_events')}</option>
                                    <option value="MEDIUM" selected>${t('settings.sections.medium_medium_high_critical')}</option>
                                    <option value="HIGH">${t('settings.sections.high_high_critical_only')}</option>
                                    <option value="CRITICAL">${t('settings.sections.critical_critical_emergencies_only')}</option>
                                </select>
                            </div>
                        </div>

                        <!-- SMTP server details -->
                        <div class="us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-p-12px us-mb-14px">
                            <div class="us-fw-700 us-c-fg-slate-700 us-fs-0_82rem us-mb-10px us-tt-uppercase us-d-flex us-ai-center us-gap-6px">
                                <span>⚙️</span> ${t('settings.sections.smtp_server_connection')}
                            </div>
                            <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-180px-1fr us-gap-10px">
                                <div>
                                    <label class="us-fs-0_75rem us-fw-600 us-c-fg-slate-500">${t('settings.sections.smtp_host')}</label>
                                    <input type="text" id="email-smtp-server" placeholder="smtp.office365.com" class="us-w-100pc us-p-6px-10px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_82rem">
                                </div>
                                <div>
                                    <label class="us-fs-0_75rem us-fw-600 us-c-fg-slate-500">${t('settings.sections.smtp_port')}</label>
                                    <input type="number" id="email-smtp-port" placeholder="587" value="587" class="us-w-100pc us-p-6px-10px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_82rem">
                                </div>
                                <div>
                                    <label class="us-fs-0_75rem us-fw-600 us-c-fg-slate-500">${t('settings.sections.smtp_username')}</label>
                                    <input type="text" id="email-smtp-user" placeholder="user@example.com" class="us-w-100pc us-p-6px-10px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_82rem">
                                </div>
                                <div>
                                    <label class="us-fs-0_75rem us-fw-600 us-c-fg-slate-500">${t('settings.sections.smtp_password_token')}</label>
                                    <input type="text" class="omnia-secret us-w-100pc us-p-6px-10px us-b-1px-solid-ln-slate-300 us-r-6px us-fs-0_82rem" autocomplete="off" spellcheck="false" id="email-smtp-password" placeholder="••••••••">
                                </div>
                            </div>
                            <div class="us-d-flex us-gap-16px us-mt-10px us-fs-0_8rem us-c-fg-slate-600">
                                <label class="us-d-flex us-ai-center us-gap-5px us-cur-pointer">
                                    <input type="checkbox" id="email-use-tls" checked>
                                    <span>${t('settings.sections.protocol_port', { protocol: 'STARTTLS', port: 587 })}</span>
                                </label>
                                <label class="us-d-flex us-ai-center us-gap-5px us-cur-pointer">
                                    <input type="checkbox" id="email-use-ssl">
                                    <span>${t('settings.sections.protocol_port', { protocol: 'SSL', port: 465 })}</span>
                                </label>
                            </div>
                        </div>

                        <!-- Pulsanti di Azione -->
                        <div class="us-d-flex us-jc-space-between us-ai-center us-fwr-wrap us-gap-10px us-bt-1px-solid-ln-slate-200 us-pt-12px">
                            <button type="button" class="btn" data-on-click="sendTestEmailNotification">
                                ${t('settings.sections.send_test_email')}
                            </button>
                            <button type="button" class="btn btn-primary" data-on-click="saveEmailSettings">
                                ${t('settings.sections.save_email_settings')}
                            </button>
                        </div>
                    </div>
                </div>

            </div>
        `;
    };

    // Sicurezza › Regole automatiche: the automation level of each activity (settings_automations.js)
    Omnia.settings.renderSettingsAiTab = function(ctx) {
        const { activeTab } = ctx;
        return `
            <div id="settings-tab-ai" class="settings-tab-pane ${activeTab === 'ai' ? 'active' : ''}">
                ${Omnia.settings.renderSettingsAutomationsCard ? Omnia.settings.renderSettingsAutomationsCard() : ''}
            </div>
        `;
    };

    Omnia.settings.renderSettingsUsersTab = function(ctx) {
        const { canManageUsers, activeTab, whOptionsHTML, user } = ctx;
        return `
            <div id="settings-tab-users" class="settings-tab-pane ${activeTab === 'users' ? 'active' : ''}">
                ${canManageUsers ? `
                    <div class="settings-card">
                        <div class="settings-card-header">
                            <div>
                                <h3>
                                    <span>👥</span> ${t('settings.sections.user_management_access_permissions')}
                                </h3>
                                <p>${t('settings.sections.assign_roles_geographic_sites')}</p>
                            </div>
                            <div class="user-invite-actions">
                                <button type="button" class="btn btn-primary" data-on-click="Omnia.settings.invites.open">✉️ ${escapeHTML(t(Omnia.settings.invites && Omnia.settings.invites.isPrivate() ? 'user_invites.invite_button_private' : 'user_invites.invite_button'))}</button>
                                <button type="button" class="btn" data-on-click="openUserModal" title="${escapeHTML(t('user_invites.create_with_password_hint'))}">➕ ${escapeHTML(t('user_invites.create_with_password'))}</button>
                            </div>
                        </div>

                        <!-- Toolbar Ricerca, Filtri & Paginazione -->
                        <div class="us-d-flex us-gap-10px us-mb-15px us-fwr-wrap us-ai-center us-jc-space-between us-bg-bg-slate-50 us-p-12px us-r-10px us-b-1px-solid-ln-slate-200">
                            <div class="us-d-flex us-gap-8px us-f-1 us-minw-260px">
                                <input type="text" id="user-search-input" placeholder="${t('settings.sections.search_user_role_department')}" data-on-input="debounceUserSearch" data-args='["$value"]' class="us-f-1 us-p-8px-12px us-r-8px us-b-1px-solid-ln-slate-300 us-fs-0_88rem us-bg-bg-white">
                                <select id="user-location-filter" data-on-change="filterUsersByLocation" data-args='["$value"]' class="us-p-8px-12px us-r-8px us-b-1px-solid-ln-slate-300 us-fs-0_88rem us-bg-bg-white">
                                    <option value="">📍 ${t('settings.sections.all_locations')}</option>
                                    ${whOptionsHTML}
                                </select>
                            </div>
                            <div id="users-pagination-bar" class="us-d-flex us-ai-center us-gap-8px">
                                <!-- Paginatore dinamico -->
                            </div>
                        </div>

                        <!-- Colonne Tabella Utenti -->
                        <div class="data-table-container">
                            <table class="data-table">
                                <thead>
                                    <tr>
                                        <th>${t('settings.sections.user')}</th>
                                        <th>${t('settings.sections.role')}</th>
                                        <th>${t('settings.sections.scope')}</th>
                                        <th>${t('settings.sections.assigned_location')}</th>
                                        <th>${t('settings.sections.authorized_departments')}</th>
                                        <th class="us-ta-right us-w-180px">${t('settings.sections.actions')}</th>
                                    </tr>
                                </thead>
                                <tbody id="users-table-tbody">
                                    <tr><td colspan="6" class="us-ta-center us-p-20px us-c-fg-slate-500">${t('settings.sections.loading_users')}</td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                    ${Omnia.settings.invites ? Omnia.settings.invites.renderCard() : ''}
                    ${Omnia.settings.renderSettingsSessionTimeoutCard ? Omnia.settings.renderSettingsSessionTimeoutCard() : ''}
                ` : `
                    <!-- Local Profile Summary -->
                    <div class="settings-card">
                        <div class="settings-card-header">
                            <div>
                                <h3>
                                    <span>👤</span> ${t('settings.sections.user_profile_operational_permissions')}
                                </h3>
                                <p>${t('settings.sections.summary_permissions_geographic_scope')}</p>
                            </div>
                        </div>
                        <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-200px-1fr us-gap-12px">
                            <div class="us-bg-bg-slate-50 us-p-12px us-r-8px us-b-1px-solid-ln-slate-200">
                                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-bold">${t('settings.sections.user_alt')}</div>
                                <div class="us-fs-0_95rem us-fw-bold us-c-fg-slate-800 us-mt-2px">${escapeHTML((user && user.username) || '-')}</div>
                            </div>
                            <div class="us-bg-bg-slate-50 us-p-12px us-r-8px us-b-1px-solid-ln-slate-200">
                                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-bold">${t('settings.sections.assigned_role')}</div>
                                <div class="us-fs-0_95rem us-fw-bold us-c-fg-sky-600 us-mt-2px">${escapeHTML((user && Omnia.settings.roleName(user.role)) || '-')}</div>
                            </div>
                            <div class="us-bg-bg-slate-50 us-p-12px us-r-8px us-b-1px-solid-ln-slate-200">
                                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-bold">${t('settings.sections.assigned_location_alt')}</div>
                                <div class="us-fs-0_95rem us-fw-bold us-c-fg-slate-800 us-mt-2px">${escapeHTML(Omnia.settings.placeLabel((user && user.assigned_location) || '—'))} (${escapeHTML(Omnia.settings.scopeLabel((user && user.scope) || 'Global'))})</div>
                            </div>
                            <div class="us-bg-bg-slate-50 us-p-12px us-r-8px us-b-1px-solid-ln-slate-200">
                                <div class="us-fs-0_72rem us-c-fg-slate-500 us-fw-bold">${t('settings.sections.assigned_departments')}</div>
                                <div class="us-fs-0_95rem us-fw-bold us-c-fg-slate-800 us-mt-2px">${escapeHTML((user && user.assigned_department) || t('settings.sections.all'))}</div>
                            </div>
                        </div>
                    </div>
                `}
            </div>
        `;
    };

})(window);

