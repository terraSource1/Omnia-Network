// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings: my account (profile and language, password, this computer) and
// the system cards (backup and restore, diagnostics). Session 4i: each of these lives in one place
// only, the language and the signed-in user are no longer repeated at the top of the page.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const LANGUAGES = [['it', 'Italiano'], ['de', 'Deutsch'], ['en', 'English'], ['fr', 'Français'], ['es', 'Español']];

    window.settingsDownloadBackup = function() {
        window.downloadDatabaseBackup();
    };
    // "Clean disconnection log": the prune dialog when its module is loaded, else the disconnection log view
    window.settingsCleanHistory = function() {
        if (typeof window.pruneDisconnectionsModal === 'function') window.pruneDisconnectionsModal();
        else loadView('registro-disconnessioni', t('settings.system.disconnection_logs'));
    };
    window.settingsOpenMyPassword = function() {
        if (Omnia.nav && Omnia.nav.myPassword) Omnia.nav.myPassword.openModal();
    };

    // Il mio account › profile: who is signed in, with which role, site and departments, and the language
    Omnia.settings.renderProfileCard = function(ctx) {
        const { currentLang, user } = ctx;
        const u = user || {};
        const options = LANGUAGES.map(([code, name]) =>
            `<option value="${code}" ${currentLang === code ? 'selected' : ''}>${name}</option>`).join('');
        return `
            <div class="settings-card" id="cfg-profile-card">
                <dl class="cfg-profile">
                    <div><dt>${t('settings.sections.user_alt')}</dt><dd>${escapeHTML(u.username || '—')}</dd></div>
                    <div><dt>${t('settings.sections.assigned_role')}</dt><dd>${escapeHTML(Omnia.settings.roleName(u.role) || '—')}</dd></div>
                    <div><dt>${t('settings.sections.assigned_location_alt')}</dt><dd>${escapeHTML(Omnia.settings.placeLabel(u.assigned_location || '—'))} (${escapeHTML(Omnia.settings.scopeLabel(u.scope || 'Global'))})</dd></div>
                    <div><dt>${t('settings.sections.assigned_departments')}</dt><dd>${escapeHTML(u.assigned_department || t('settings.sections.all'))}</dd></div>
                </dl>
                <label class="cfg-field" for="cfg-lang-select">
                    <span>${t('settings.system.interface_language')}</span>
                    <select id="cfg-lang-select" class="cfg-input" data-on-change="changeSystemLanguage" data-args='["$value"]' data-testid="lang-select">${options}</select>
                </label>
            </div>`;
    };

    Omnia.settings.renderPasswordCard = function() {
        return `
            <div class="settings-card" id="cfg-password-card">
                <button type="button" class="btn" data-on-click="settingsOpenMyPassword">${t('config.item.password.button')}</button>
            </div>`;
    };

    // Il mio account › this computer: kept in this browser only (localStorage)
    Omnia.settings.renderDeviceCard = function() {
        const standard = localStorage.getItem('omnia_perf_mode') === 'standard';
        return `
            <div class="settings-card" id="cfg-device-card">
                <fieldset class="cfg-choice" id="cfg-graphics">
                    <legend>${t('settings.sections.image_quality_graphics_rendering')} <span class="cfg-badge">${t('config.only_this_browser')}</span></legend>
                    <label><input type="radio" name="omnia_graphics_mode" value="ultra-light" data-on-change="setGraphicsMode" data-args='["ultra-light"]' ${standard ? '' : 'checked'}>
                        <span><strong>${t('settings.sections.maximum_lightness_speed')}</strong> (${t('settings.sections.recommended')})<br><small>${t('settings.sections.uses_highly_optimized_webp')}</small></span></label>
                    <label><input type="radio" name="omnia_graphics_mode" value="standard" data-on-change="setGraphicsMode" data-args='["standard"]' ${standard ? 'checked' : ''}>
                        <span><strong>${t('settings.sections.standard_advanced_effects_full')}</strong><br><small>${t('settings.sections.enables_full_dynamic_css')}</small></span></label>
                </fieldset>
                <div class="cfg-row" id="cfg-printer">
                    <span>${t('settings.sections.preferred_printer')} <span class="cfg-badge">${t('config.only_this_browser')}</span></span>
                    <button type="button" class="btn btn-sm" data-on-click="settingsOpenPrinterModal">${t('config.item.printer.button')}</button>
                </div>
            </div>`;
    };

    // Sistema › Backup e ripristino: Admin-only on the server (/api/system/backup)
    Omnia.settings.renderSettingsSystemTab = function(ctx) {
        const { activeTab } = ctx;
        if (!window.canDo('admin')) return '';
        return `
            <div id="settings-tab-system" class="settings-tab-pane ${activeTab === 'system' ? 'active' : ''}">
                <div class="settings-card" id="cfg-backup-card">
                    <div class="settings-card-header">
                        <div>
                            <h3>${t('settings.system.database_backup_data_security')}</h3>
                            <p>${t('settings.system.create_consistent_live_sqlite')}</p>
                        </div>
                        <div class="cfg-actions">
                            <button type="button" class="btn btn-primary" data-on-click="openBackupRecoveryModal" data-args='["export"]'>${t('settings.system.disaster_recovery_center')}</button>
                            <button type="button" class="btn" data-on-click="openBackupRecoveryModal" data-args='["snapshots"]'>${t('settings.system.restore_points')}</button>
                            <button type="button" class="btn" data-on-click="settingsDownloadBackup">${t('settings.system.download_snapshot')}</button>
                            <button type="button" class="btn" data-on-click="openBackupRecoveryModal" data-args='["settings"]'>${t('settings.system.retention_diagnostics')}</button>
                        </div>
                    </div>
                    <p class="cfg-muted">Database: <code>data/omnia_database.db</code> · SQLite WAL · ${t('settings.system.formats')} .DB .ZIP .SQL .JSON .CSV</p>
                    <div class="cfg-row">
                        <strong>${t('settings.system.current_restore_points_archived')}</strong>
                        <button type="button" class="btn btn-ghost btn-sm" data-on-click="openBackupRecoveryModal" data-args='["snapshots"]'>${t('settings.system.show_all_dr_center')}</button>
                    </div>
                    <div id="settings-backups-list">
                        <div class="cfg-muted">${t('settings.system.loading_backups')}</div>
                    </div>
                    <div id="auto-backup-panel"></div>
                    <div id="restore-test-panel"></div>
                </div>
            </div>
        `;
    };

    // Sistema › Diagnostica e licenza: network checks (tools, not settings) and the tested size
    Omnia.settings.renderMaintenanceCard = function() {
        return `
            <div class="settings-card" id="cfg-maintenance-card">
                <p data-testid="scale-tested-limit" class="cfg-muted">${t('scale.tested_limit')}</p>
                <div class="cfg-actions">
                    <button type="button" class="btn" data-on-click="settingsTestNetworkLatency">${t('settings.sections.check_network_latency')}</button>
                    <button type="button" class="btn" data-on-click="settingsOpenAdvancedDiagnostics">${t('settings.sections.advanced_system_diagnostics')}</button>
                    <button type="button" class="btn" data-on-click="settingsOpenDisconnectionLogs">${t('settings.sections.view_disconnection_logs')}</button>
                    <button type="button" class="btn" data-on-click="settingsCleanHistory">${t('settings.system.clean_history')}</button>
                </div>
            </div>`;
    };

    const FORMATS = ['sqlite', 'zip', 'sql', 'json', 'csv'];

    window.loadBackupsList = async function() {
        if (window.OmniaAutoBackup) window.OmniaAutoBackup.load();
        if (window.OmniaRestoreTest) window.OmniaRestoreTest.load();
        const listEl = document.getElementById('settings-backups-list');
        if (!listEl) return;
        try {
            const res = await Omnia.api.get(`${API_URL}/api/system/backup/list`, { withStatus: true });
            if (res.ok) {
                const data = res.data;
                if (!data.backups || data.backups.length === 0) {
                    listEl.innerHTML = `<div class="cfg-muted">${t('settings.system.no_local_backups_found')}</div>`;
                    return;
                }
                listEl.innerHTML = `<ul class="cfg-backups">${data.backups.slice(0, 5).map(b => {
                    const fmt = (b.format || 'sqlite').toLowerCase();
                    const known = FORMATS.includes(fmt) ? fmt : 'sqlite';
                    return `
                        <li class="cfg-backup${b.is_safety_rollback ? ' cfg-backup-safety' : ''}">
                            <span class="cfg-backup-name"><strong>${escapeHTML(b.filename)}</strong>
                                <span class="cfg-badge cfg-badge-${known}">${escapeHTML(fmt.toUpperCase())}</span>
                                ${b.is_safety_rollback ? '<span class="cfg-badge">Rollback</span>' : ''}
                                <span class="cfg-muted">${escapeHTML(b.created_at)}</span></span>
                            <span class="cfg-backup-actions">
                                <span class="tech-badge success">${escapeHTML(b.size_kb)} KB</span>
                                <a href="/api/system/backup/download?filename=${encodeURIComponent(b.filename)}" download class="btn btn-sm">${t('settings.system.download')}</a>
                                <button type="button" class="btn btn-sm btn-ghost" data-on-click="openBackupRecoveryModal" data-args='["snapshots"]'>${t('settings.system.manage_dr_center')}</button>
                            </span>
                        </li>`;
                }).join('')}</ul>`;
            }
        } catch(e) {
            listEl.innerHTML = `<div class="cfg-error">${t('settings.system.error_loading_backup_list')}</div>`;
        }
    };

    window.setGraphicsMode = function(mode) {
        localStorage.setItem('omnia_perf_mode', mode);
        if (typeof window.applyGraphicsMode === 'function') {
            window.applyGraphicsMode(mode);
        }
        const msg = mode === 'ultra-light'
            ? t('settings.system.maximum_lightness_mode_activated')
            : t('settings.system.standard_full_glassmorphism_mode');
        if (typeof window.showSystemNotification === 'function') {
            window.showSystemNotification({ title: t('settings.system.omnia_graphics'), desc: msg });
        }
    };

})(window);
