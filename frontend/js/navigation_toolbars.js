// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation Toolbars & Context Actions
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
Omnia.nav = Omnia.nav || {};
// used only in this module
let openModuleSwitcherModal;

// Buttons of the toolbar currently shown; their markup refers to them by index
let areaToolbarButtons = [];
window.runAreaToolbarAction = function(index) {
    const button = areaToolbarButtons[index];
    if (button) button.action();
};

window.updateAreaToolbar = function(activeView) {
    const container = document.getElementById('area-context-toolbar');
    if (!container) return;
    
    const v = (activeView || window.currentActiveView || 'monitor-struttura').toLowerCase();
    let buttons = [];

    const getIcon = (name, fallback) => (Omnia.icons && typeof Omnia.icons.get === 'function') ? Omnia.icons.get(name, 14) : fallback;

    if (v.includes('struttura') || v.includes('monitor-struttura') || v === 'dashboard') {
        buttons = [];
    } else if (v.includes('scanner') || v.includes('lan')) {
        buttons = [
            { 
                label: t('nav.toolbars.print_results'), 
                title: t('nav.toolbars.print_network_scan_results'), 
                icon: getIcon('printer', '🖨️'), 
                cls: 'panel-btn primary', 
                action: () => { if (typeof window.printScanResults === "function") window.printScanResults(); else window.print(); }
            }
        ];
    } else if (v.includes('infrastruttura') || v.includes('router') || v.includes('network-hub')) {
        buttons = [];
    } else if (v.includes('inventar') || v.includes('assets') || v.includes('hardware')) {
        buttons = [
            { 
                label: t('nav.toolbars.new_device'), 
                title: t('nav.toolbars.register_new_hardware_asset'), 
                icon: getIcon('plus', '➕'), 
                cls: 'panel-btn primary', 
                action: () => { if (typeof window.openNewAssetModal === "function") window.openNewAssetModal(); }
            },
            { 
                label: t('nav.toolbars.csv_export'), 
                title: t('nav.toolbars.export_inventory_list_as'), 
                icon: getIcon('download', '💾'), 
                cls: 'panel-btn', 
                action: () => { if (typeof Omnia.nav.exportCurrentAreaData === "function") Omnia.nav.exportCurrentAreaData(); }
            },
            { 
                label: t('nav.toolbars.refresh'), 
                title: t('nav.toolbars.refresh_device_status_reload'), 
                icon: getIcon('refresh', '🔄'), 
                cls: 'panel-btn', 
                action: () => { if (typeof renderInventarioHardwareView === "function") renderInventarioHardwareView(); }
            }
        ];
    } else if (v.includes('disconnessioni') || v.includes('verbindungsabbrueche')) {
        buttons = [];
    } else if (v.includes('manutenzione') || v.includes('valutazioni')) {
        buttons = [];
    } else if (v.includes('settings') || v.includes('impostazioni')) {
        buttons = [];
    }

    areaToolbarButtons = buttons;
    container.innerHTML = buttons.map((b, i) => `
        <button class="btn btn-sm ${b.cls}" 
                role="button"
                aria-label="${escapeHTML(b.title || b.label)}"
                
                title="${escapeHTML(b.title)}" 
                data-on-click="runAreaToolbarAction" data-args="[${i}]">
            <span class="us-d-inline-flex us-ai-center">${b.icon}</span>
            <span class="us-fw-600">${escapeHTML(b.label)}</span>
        </button>
    `).join('');
};

Omnia.nav.closeAllTopbarMenus = function() {
    document.querySelectorAll('.menu-dropdown-pane').forEach(p => p.classList.remove('show'));
    document.querySelectorAll('.menu-bar-btn').forEach(btn => btn.classList.remove('active'));
};

window.triggerMenuAction = async function(action) {
    Omnia.nav.closeAllTopbarMenus();
    const activeView = (window.currentActiveView || 'monitor-struttura').toLowerCase();

    switch (action) {
        case 'new':
            if (activeView.includes('struttura') || activeView.includes('monitor-struttura') || activeView === 'dashboard') {
                if (typeof window.openCreateSectorModal === 'function') window.openCreateSectorModal();
                else if (typeof window.openNewAssetModal === 'function') window.openNewAssetModal();
            } else if (activeView.includes('scanner') || activeView.includes('lan')) {
                if (typeof window.runLANScanNow === 'function') window.runLANScanNow();
            } else if (activeView.includes('inventar') || activeView.includes('assets') || activeView.includes('hardware')) {
                if (typeof window.openNewAssetModal === 'function') window.openNewAssetModal();
            } else if (activeView.includes('manutenzione') || activeView.includes('valutazioni')) {
                if (Omnia.maintenance && Omnia.maintenance.panel) Omnia.maintenance.panel.openCheckForm();
            } else if (activeView.includes('settings') || activeView.includes('impostazioni')) {
                const activeTab = document.querySelector('.settings-tab-btn.active')?.dataset?.tab || 'warehouses';
                if (activeTab === 'users' && typeof window.openUserModal === 'function') {
                    window.openUserModal();
                } else if (typeof window.openWarehouseModal === 'function') {
                    window.openWarehouseModal();
                } else if (typeof window.openUserModal === 'function') {
                    window.openUserModal();
                }
            } else {
                if (typeof window.openNewAssetModal === 'function') window.openNewAssetModal();
            }
            break;

        case 'open':
            openModuleSwitcherModal();
            break;

        case 'save':
            localStorage.setItem('omnia_state_saved', new Date().toISOString());
            const saveMsg = t('nav.toolbars.preferences_display_settings_successfully');
            window.showToast(saveMsg, 'success');
            break;

        case 'save_as':
            if (typeof Omnia.nav.openExportHubModal === 'function') {
                Omnia.nav.openExportHubModal();
            } else if (typeof Omnia.nav.exportCurrentAreaData === 'function') {
                Omnia.nav.exportCurrentAreaData();
            }
            break;

        case 'print_current':
            if (typeof Omnia.nav.printCurrentModuleReport === 'function') {
                Omnia.nav.printCurrentModuleReport();
            } else if (activeView.includes('scanner') && typeof window.printScanResults === 'function') {
                window.printScanResults();
            } else {
                window.print();
            }
            break;

        case 'backup_db':
            if (typeof window.openBackupRecoveryModal === 'function') {
                window.openBackupRecoveryModal('export');
            } else {
                window.downloadDatabaseBackup();
            }
            break;

        case 'close':
            const closeTitle = t('nav.toolbars.log_out');
            const confirmMsg = t('nav.toolbars.confirm_logout');
            const confirmBtnText = t('nav.toolbars.log_out_alt');
            const cancelBtnText = t('nav.toolbars.cancel');

            const confirmedLogout = await window.showConfirmDialog({
                title: closeTitle,
                message: confirmMsg,
                variant: 'warning',
                icon: '🚪',
                confirmText: confirmBtnText,
                cancelText: cancelBtnText
            });

            if (confirmedLogout) {
                if (typeof logout === 'function') logout();
                else {
                    localStorage.removeItem('omnia_user');
                    window.location.href = 'login.html';
                }
            }
            break;

        case 'zoom_in':
            if (typeof Omnia.nav.adjustZoom === 'function') Omnia.nav.adjustZoom(0.1);
            else {
                const cur = parseFloat(document.body.style.zoom || '1.0');
                document.body.style.zoom = (cur + 0.1).toFixed(2);
            }
            break;

        case 'zoom_out':
            if (typeof Omnia.nav.adjustZoom === 'function') Omnia.nav.adjustZoom(-0.1);
            else {
                const cur = parseFloat(document.body.style.zoom || '1.0');
                if (cur > 0.6) document.body.style.zoom = (cur - 0.1).toFixed(2);
            }
            break;

        case 'zoom_reset':
            if (typeof Omnia.nav.adjustZoom === 'function') Omnia.nav.adjustZoom(0, true);
            else document.body.style.zoom = '1.0';
            break;

        case 'fullscreen':
            if (!document.fullscreenElement) {
                document.documentElement.requestFullscreen().catch(() => {});
            } else {
                if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
            }
            break;

        case 'fit_screen':
            if (window.OmniaScreenAdapter && typeof window.OmniaScreenAdapter.applyAdaptiveScale === 'function') {
                window.OmniaScreenAdapter.applyAdaptiveScale();
                if (typeof window.showToast === 'function') {
                    const msg = t('nav.toolbars.display_resolution_optimally_adjusted');
                    window.showToast(msg, 'info');
                }
            } else if (typeof toggleDisplayScaleModal === 'function') {
                toggleDisplayScaleModal();
            }
            break;

        case 'reload_active':
            if (typeof Omnia.nav.reloadCurrentView === 'function') {
                Omnia.nav.reloadCurrentView();
            } else if (typeof loadView === 'function' && window.currentActiveView) {
                loadView(window.currentActiveView, window.currentActiveTitle || 'Omnia-Network');
                if (typeof window.showToast === 'function') {
                    const msg = t('nav.toolbars.view_metrics_refreshed');
                    window.showToast(msg, 'info');
                }
            } else {
                location.reload();
            }
            break;

        case 'preferences':
            loadView('settings', '⚙️ ' + t('settings'));
            break;

        case 'printers':
            if (window.OmniaQuickTools && typeof window.OmniaQuickTools.openPrinterModal === 'function') {
                window.OmniaQuickTools.openPrinterModal();
            } else {
                loadView('inventario-hardware', t('nav_area_inventario_hardware_title'));
            }
            break;

        case 'connections':
            window.testNetworkConnections();
            break;

        case 'quick_scan':
            if (activeView.includes('scanner')) {
                if (typeof window.runLANScanNow === 'function') window.runLANScanNow();
            } else {
                if (typeof loadView === 'function') {
                    loadView('scanner-lan', t('nav_area_scanner_lan_title'));
                    setTimeout(() => {
                        if (typeof window.runLANScanNow === 'function') window.runLANScanNow();
                    }, 400);
                }
            }
            break;

        case 'advanced_options':
            window.openAdvancedDiagnosticsModal();
            break;

        case 'clear_cache':
            window.openClearCacheModal();
            break;

        // session 20b-win: several monitors (multi_window.js, multi_wall.js)
        case 'new_window':
            if (Omnia.multiWindow) Omnia.multiWindow.openCurrent();
            break;

        case 'restore_windows':
            if (Omnia.multiWindow) Omnia.multiWindow.restore();
            break;

        case 'control_wall':
            if (Omnia.multiWall) Omnia.multiWall.open();
            break;
    }
};

window.openModuleFromSwitcher = function(id, name) {
    window.hideModalOverlay();
    loadView(id, name);
};

openModuleSwitcherModal = function() {
    const modalArea = document.getElementById('modal-content-area');
    if (!modalArea) return;

    const modules = [
        { id: 'monitor-struttura', name: t('nav_area_monitor_struttura'), desc: t('it_structure_diagram_desc') },
        { id: 'scanner-lan', name: t('nav_area_scanner_lan'), desc: t('hw_lan_scan_desc') },
        { id: 'infrastruttura-rete', name: t('nav_area_infrastruttura_rete'), desc: t('net_hub_desc') },
        { id: 'inventario-hardware', name: t('nav_area_inventario_hardware'), desc: t('it_table_desc') },
        { id: 'manutenzione', name: t('nav_area_manutenzione'), desc: t('nav.toolbars.module_maintenance_desc') },
        { id: 'settings', name: t('nav_area_configurazione'), desc: t('settings_desc') }
    ];

    modalArea.innerHTML = `
        <div class="us-bb-1px-solid-ln-slate-200 us-pb-10px us-mb-14px">
            <h2 class="us-m-0 us-fs-1_2rem us-fw-700 us-c-fg-slate-900 us-ls-0_01em">
                ${t('access_module')}
            </h2>
            <p class="us-m-4px-0-0-0 us-c-fg-slate-500 us-fs-0_84rem">
                ${t('nav.toolbars.select_omnia_module_direct')}
            </p>
        </div>
        <div role="menu" class="us-d-flex us-fd-column us-gap-8px us-maxh-440px us-oy-auto">
            ${modules.map(m => `
                <button type="button" role="menuitem" class="btn btn-choice btn-choice-stack" data-on-click="openModuleFromSwitcher" data-args="${escapeHTML(JSON.stringify([m.id, m.name]))}">
                    <div class="us-fw-600 us-fs-0_92rem us-c-fg-slate-900 us-mb-2px">${m.name}</div>
                    <div class="us-fs-0_78rem us-c-fg-slate-500 us-lh-1_35">${m.desc}</div>
                </button>
            `).join('')}
        </div>
        <div class="us-mt-14px us-bt-1px-solid-ln-slate-200 us-pt-10px us-ta-right">
            <button class="panel-btn" role="button" aria-label="${t('close')}" data-on-click="hideModalOverlay">${t('close')}</button>
        </div>
    `;
    document.getElementById('modal-overlay').style.display = 'flex';
};
