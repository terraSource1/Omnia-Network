// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Classic Tools Menu (Menu Classico Strumenti / Werkzeuge)
// Menu a discesa desktop-grade (Multi-Monitor, Schermo Intero, Scala Risoluzione, Stampanti e Info)

(function(window, document) {
    'use strict';

    const PRINTER_STORAGE_KEY = 'omnia_default_printer_name';
    const PRINTER_FORMAT_KEY = 'omnia_default_printer_format';
    const PRINTER_IP_KEY = 'omnia_default_printer_ip';
    const PRINTER_PORT_KEY = 'omnia_default_printer_port';
    const PRINTER_MODE_KEY = 'omnia_default_printer_mode';
    const PRINTER_TERMINAL_KEY = 'omnia_current_terminal_name';

    // name: the value saved for a preset; aliases: names older versions saved in the other languages
    const PRINTER_PRESETS = [
        { 
            id: 'system', 
            name: 'Stampante di Sistema (Predefinita)', 
            aliases: ['Systemstandard-Drucker', 'System Default Printer', 'Imprimante système par défaut', 'Impresora predeterminada del sistema'],
            desc: 'Predefinita del PC', 
            deDesc: 'PC-Standard' 
        },
        { 
            id: 'pdf', 
            name: 'Salva come PDF (Virtuale)', 
            aliases: ['Als PDF speichern (Virtuell)', 'Save as PDF (Virtual)', 'Enregistrer au format PDF (Virtuel)', 'Guardar como PDF (Virtual)'],
            desc: 'Esportazione documento', 
            deDesc: 'Dokumenten-Export' 
        }
    ];

    function getPresetDisplayName(p) {
        return t(`quick_tools.printer.preset.${p.id}`);
    }

    function isPresetName(p, printerName) {
        return printerName === p.name || printerName === getPresetDisplayName(p) || p.aliases.includes(printerName);
    }

    const OmniaQuickTools = {
        getPrinter() {
            return localStorage.getItem(PRINTER_STORAGE_KEY) || PRINTER_PRESETS[0].name;
        },

        getPrinterFormat() {
            return localStorage.getItem(PRINTER_FORMAT_KEY) || 'A4';
        },

        getPrinterIP() {
            return localStorage.getItem(PRINTER_IP_KEY) || '';
        },

        getPrinterPort() {
            return localStorage.getItem(PRINTER_PORT_KEY) || '9100';
        },

        getPrinterMode() {
            return localStorage.getItem(PRINTER_MODE_KEY) || 'dialog';
        },

        getTerminal() {
            return localStorage.getItem(PRINTER_TERMINAL_KEY) || '';
        },

        savePrinter(name, format, ip = null, terminal = null, port = null, mode = null) {
            if (name) {
                localStorage.setItem(PRINTER_STORAGE_KEY, name.trim());
            }
            if (format) {
                localStorage.setItem(PRINTER_FORMAT_KEY, format);
            }
            if (ip !== null) {
                localStorage.setItem(PRINTER_IP_KEY, ip.trim());
            }
            if (terminal !== null) {
                localStorage.setItem(PRINTER_TERMINAL_KEY, terminal.trim());
            }
            if (port !== null) {
                localStorage.setItem(PRINTER_PORT_KEY, String(port).trim());
            }
            if (mode !== null) {
                localStorage.setItem(PRINTER_MODE_KEY, mode);
            }
            const msg = t('quick_tools.printer.saved', { name });
            
            if (typeof showToast === 'function') {
                showToast(msg, 'success');
            }
            this.renderMenu();
        },

        // session 20b-win: the new window opens on this page (multi_window.js)
        restoreWindows() {
            if (Omnia.multiWindow) Omnia.multiWindow.restore();
        },

        openControlWall() {
            if (Omnia.multiWall) Omnia.multiWall.open();
        },

        openSecondaryWindow() {
            if (Omnia.multiWindow) return Omnia.multiWindow.openCurrent();
            try {
                const screenW = window.screen.availWidth || 1920;
                const screenH = window.screen.availHeight || 1080;
                const width = Math.min(screenW, 1400);
                const height = Math.min(screenH, 900);
                const left = (window.screenX !== undefined ? window.screenX : 50) + 30;
                const top = (window.screenY !== undefined ? window.screenY : 50) + 30;
                const windowFeatures = `width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes,status=yes,menubar=no,toolbar=no`;
                const newWin = window.open('index.html', '_blank', windowFeatures);
                if (!newWin || newWin.closed || typeof newWin.closed === 'undefined') {
                    window.open('index.html', '_blank');
                } else {
                    newWin.focus();
                }
            } catch(e) {
                window.open('index.html', '_blank');
            }
        },

        toggleMenu(event) {
            if (event) {
                event.stopPropagation();
            }
            const dropdown = document.getElementById('quick-tools-dropdown');
            if (!dropdown) return;

            // Chiudi eventuale menu profilo
            const profileDd = document.getElementById('profile-dropdown');
            if (profileDd) profileDd.style.display = 'none';

            const isOpen = dropdown.style.display === 'block';
            if (isOpen) {
                this.closeMenu();
            } else {
                this.renderMenu();
                dropdown.style.display = 'block';
                const btn = document.getElementById('btn-quick-tools');
                if (btn) btn.setAttribute('aria-expanded', 'true');
            }
        },

        closeMenu() {
            const dropdown = document.getElementById('quick-tools-dropdown');
            if (dropdown) {
                dropdown.style.display = 'none';
            }
            const btn = document.getElementById('btn-quick-tools');
            if (btn) btn.setAttribute('aria-expanded', 'false');
        },

        renderMenu() {
            const dropdown = document.getElementById('quick-tools-dropdown');
            if (!dropdown) return;

            const getIcon = (name, size = 15) => {
                if (Omnia.icons && typeof Omnia.icons.get === 'function') {
                    return Omnia.icons.get(name, size);
                }
                return '';
            };

            const isFullscreen = !!document.fullscreenElement;
            const currentPrinter = this.getPrinter();
            const currentScale = window.OmniaScreenAdapter ? Math.round(window.OmniaScreenAdapter.currentScale * 100) : 100;
            const currentMode = window.OmniaScreenAdapter ? window.OmniaScreenAdapter.mode : 'auto';

            // Localized labels
            const L = {
                secDisplay: t('quick_tools.menu.display_section'),
                splitWin: t('multi_window.open_here'),
                splitDesc: t('quick_tools.menu.split_badge'),
                fullscreen: isFullscreen ? t('quick_tools.menu.exit_fullscreen') : t('quick_tools.menu.fullscreen'),
                scale: t('quick_tools.menu.scale'),
                scaleVal: `${currentScale}% (${currentMode === 'auto' ? 'Auto' : 'Lock'})`,
                secPrinter: t('quick_tools.menu.printer_section'),
                defaultPrinter: t('quick_tools.menu.default_printer'),
                printPage: t('quick_tools.menu.print_page'),
                secInfo: t('quick_tools.menu.info_section'),
                statusOnline: t('quick_tools.menu.status_online'),
                developedBy: t('quick_tools.menu.developed_by')
            };

            dropdown.innerHTML = `
                <!-- Sezione 1: Schermi & Finestre -->
                <div class="menu-section-header">${L.secDisplay}</div>

                <div class="dropdown-menu-item" data-on-click="OmniaQuickTools.runMenuAction" data-args='["openSecondaryWindow"]' role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="us-c-fg-blue-600">${getIcon('window-split', 15)}</span>
                        <span>${L.splitWin}</span>
                    </div>
                    <span class="dropdown-menu-item-badge">${L.splitDesc}</span>
                </div>

                <div class="dropdown-menu-item" data-on-click="OmniaQuickTools.runMenuAction" data-args='["restoreWindows"]' role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="quick-tools-icon-blue">${getIcon('layers', 15)}</span>
                        <span>${escapeHTML(t('multi_window.restore'))}</span>
                    </div>
                </div>

                <div class="dropdown-menu-item" data-on-click="OmniaQuickTools.runMenuAction" data-args='["openControlWall"]' role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="quick-tools-icon-blue">${getIcon('monitor', 15)}</span>
                        <span>${escapeHTML(t('multi_wall.menu'))}</span>
                    </div>
                </div>

                <div class="dropdown-menu-item" data-on-click="quickToolsFullScreen" role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="us-c-fg-emerald-600">${getIcon('fullscreen', 15)}</span>
                        <span>${L.fullscreen}</span>
                    </div>
                    <span class="dropdown-menu-item-badge">F11</span>
                </div>

                <div class="dropdown-menu-item" data-on-click="quickToolsDisplayScale" role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="us-c-fg-amber-600">${getIcon('zap', 15)}</span>
                        <span>${L.scale}</span>
                    </div>
                    <span class="dropdown-menu-item-badge us-bg-bg-blue-50 us-c-fg-blue-700">${L.scaleVal}</span>
                </div>

                <div class="dropdown-menu-divider"></div>

                <!-- Sezione 2: Stampante di Postazione -->
                <div class="menu-section-header">${L.secPrinter}</div>

                <div class="us-p-4px-12px-8px-12px">
                    <label class="us-fs-0_70rem us-c-fg-slate-500 us-fw-600 us-d-block us-mb-4px">
                        ${L.defaultPrinter}:
                    </label>
                    <select id="quick-tools-printer-dropdown-select" data-on-change="OmniaQuickTools.savePrinter" data-args='["$value"]' class="us-w-100pc us-p-5px-8px us-r-4px us-b-1px-solid-ln-slate-300 us-fs-0_78rem us-fw-600 us-bg-bg-white us-c-fg-slate-900 us-outline-none">
                        ${PRINTER_PRESETS.map(p => `
                            <option value="${p.name}" ${currentPrinter.toLowerCase().includes(p.id) || currentPrinter === p.name ? 'selected' : ''}>
                                ${getPresetDisplayName(p)}
                            </option>
                        `).join('')}
                    </select>
                </div>

                <div class="dropdown-menu-item" data-on-click="quickToolsPrint" role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="us-c-fg-slate-600">${getIcon('printer', 15)}</span>
                        <span>${L.printPage}</span>
                    </div>
                    <span class="dropdown-menu-item-badge">Ctrl+P</span>
                </div>

                <div class="dropdown-menu-divider"></div>

                <!-- Sezione 3: Info Software -->
                <div class="menu-section-header">${L.secInfo}</div>

                <div class="dropdown-menu-item info-row us-cur-pointer" data-on-click="OmniaQuickTools.runMenuAction" data-args='["showSoftwareInfo"]' role="menuitem">
                    <div class="dropdown-menu-item-left">
                        <span class="us-c-fg-blue-600">${getIcon('award', 15)}</span>
                        <div class="us-d-flex us-fd-column us-lh-1_2">
                            <span class="us-fw-600 us-fs-0_78rem">Omnia-Network</span>
                            <span class="us-fs-0_68rem us-c-fg-slate-500">${L.developedBy}</span>
                        </div>
                    </div>
                    <span class="us-d-inline-flex us-ai-center us-gap-4px us-fs-0_70rem us-c-fg-green-700 us-fw-700 us-bg-bg-emerald-50 us-b-1px-solid-ln-emerald-200 us-p-2px-6px us-r-4px">
                        <span class="status-dot green"></span> ${L.statusOnline}
                    </span>
                </div>
            `;
        },

        showSoftwareInfo() {
            window.showAlertDialog({ title: 'Omnia-Network - Enterprise Management', message: t('quick_tools.info.message') });
        },

        async openPrinterModal() {
            const modalArea = document.getElementById('modal-content-area');
            const overlay = document.getElementById('modal-overlay');
            if (!modalArea || !overlay) return;

            const curPrinter = this.getPrinter();
            const currentPreset = PRINTER_PRESETS.find(p => isPresetName(p, curPrinter));

            // Raccoglie le stampanti registrate nella rete
            let registeredPrinters = [];
            try {
                const pData = await Omnia.api.get('/api/printers/list');
                registeredPrinters = pData.printers || [];
            } catch (e) {
                console.warn('Recupero stampanti:', e);
            }

            modalArea.innerHTML = `
                <div class="us-bb-1px-solid-ln-slate-300 us-pb-10px us-mb-16px">
                    <div class="us-d-flex us-ai-center us-gap-10px">
                        <span class="us-fs-1_8rem">🖨️</span>
                        <div>
                            <h2 class="us-m-0 us-fs-1_25rem us-fw-700 us-c-fg-slate-900">
                                ${t('quick_tools.printer_modal.title')}
                            </h2>
                            <p class="us-m-2px-0-0-0 us-c-fg-slate-500 us-fs-0_82rem">
                                ${t('quick_tools.printer_modal.desc')}
                            </p>
                        </div>
                    </div>
                </div>

                <div class="us-mb-20px">
                    <label class="us-d-block us-fw-700 us-mb-8px us-fs-0_88rem us-c-fg-slate-800">
                        ${t('quick_tools.printer_modal.select_label')}
                    </label>
                    <select id="modal-select-preferred-printer" class="panel-search-input us-w-100pc us-fs-0_95rem us-fw-600 us-p-10px-12px us-r-6px us-b-1px-solid-ln-slate-300 us-bg-bg-white">
                        <optgroup label="${t('quick_tools.printer_modal.system_profiles')}">
                            ${PRINTER_PRESETS.map(p => {
                                const pName = getPresetDisplayName(p);
                                const isSel = isPresetName(p, curPrinter);
                                return `<option value="${pName}" data-format="A4" ${isSel ? 'selected' : ''}>🖨️ ${pName}</option>`;
                            }).join('')}
                        </optgroup>
                        ${registeredPrinters.length > 0 ? `
                            <optgroup label="${t('quick_tools.printer_modal.network_printers')}">
                                ${registeredPrinters.map(p => {
                                    const isSel = curPrinter === p.Nome;
                                    const fmt = (p.Nome || '').toLowerCase().includes('zebra') ? 'Zebra 100x150mm' : 'A4';
                                    return `<option value="${escapeHTML(p.Nome)}" data-ip="${escapeHTML(p.IP_Address || '')}" data-format="${fmt}" ${isSel ? 'selected' : ''}>🌐 ${escapeHTML(p.Nome)} (${escapeHTML(p.IP_Address || 'DHCP')}) ${p.Reparto ? '— ' + escapeHTML(p.Reparto) : ''}</option>`;
                                }).join('')}
                            </optgroup>
                        ` : ''}
                    </select>

                    <div class="us-mt-12px us-p-10px-12px us-bg-bg-green-50 us-b-1px-solid-ln-green-200 us-r-6px us-fs-0_82rem us-c-fg-green-800 us-d-flex us-ai-center us-jc-space-between">
                        <span>${t('quick_tools.printer_modal.currently_saved')}</span>
                        <strong class="us-c-fg-slate-900 us-fs-0_88rem">${escapeHTML(currentPreset ? getPresetDisplayName(currentPreset) : curPrinter)}</strong>
                    </div>
                </div>

                <div class="us-d-flex us-jc-flex-end us-gap-8px us-bt-1px-solid-ln-slate-200 us-pt-14px">
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay">
                        ${t('cancel')}
                    </button>
                    <button type="button" class="btn btn-primary" data-on-click="OmniaQuickTools.savePreferredPrinterOnly">
                        ${t('save')}
                    </button>
                </div>
            `;

            overlay.style.display = 'flex';
        },

        savePreferredPrinterOnly() {
            const select = document.getElementById('modal-select-preferred-printer');
            if (!select) return;

            const chosenName = select.value.trim();
            const opt = select.selectedOptions[0];
            const ip = opt ? (opt.getAttribute('data-ip') || '') : '';
            const format = opt ? (opt.getAttribute('data-format') || 'A4') : 'A4';

            this.savePrinter(chosenName, format, ip);

            const overlay = document.getElementById('modal-overlay');
            if (overlay) overlay.style.display = 'none';
        }
    };

    // Close on click outside or Escape
    document.addEventListener('click', (e) => {
        const wrapper = document.querySelector('.quick-tools-wrapper');
        if (wrapper && !wrapper.contains(e.target)) {
            OmniaQuickTools.closeMenu();
        }
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            OmniaQuickTools.closeMenu();
        }
    });

    // Menu entries (data-on-click): run the action, then close the menu, as the inline handlers did
    OmniaQuickTools.runMenuAction = function(method) {
        window.OmniaQuickTools[method]();
        window.OmniaQuickTools.closeMenu();
    };
    window.quickToolsFullScreen = function() {
        toggleFullScreen();
        window.OmniaQuickTools.closeMenu();
    };
    window.quickToolsDisplayScale = function() {
        window.OmniaQuickTools.closeMenu();
        if (window.toggleDisplayScaleModal) window.toggleDisplayScaleModal();
    };
    window.quickToolsPrint = function() {
        window.print();
        window.OmniaQuickTools.closeMenu();
    };

    window.OmniaQuickTools = OmniaQuickTools;

})(window, document);
