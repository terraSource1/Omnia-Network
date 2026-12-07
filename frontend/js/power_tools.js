// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Power tools, AI agents and ergonomics
// Contains: command palette (Ctrl+K), AI copilot (/ai), Agent Hub, barcode wedge, table multi-select

(function(window, document) {
    'use strict';
    Omnia.nav = Omnia.nav || {};

    // Audio feedback through the Web Audio API (no sound files needed)
    function playAudioFeedback(type = 'success') {
        try {
            const AudioContext = window.AudioContext || window.webkitAudioContext;
            if (!AudioContext) return;
            const ctx = new AudioContext();
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.connect(gain);
            gain.connect(ctx.destination);

            if (type === 'success') {
                osc.type = 'sine';
                osc.frequency.setValueAtTime(587.33, ctx.currentTime); // D5
                osc.frequency.setValueAtTime(880, ctx.currentTime + 0.08); // A5
                gain.gain.setValueAtTime(0.08, ctx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.22);
                osc.start(ctx.currentTime);
                osc.stop(ctx.currentTime + 0.22);
            } else if (type === 'scan') {
                osc.type = 'triangle';
                osc.frequency.setValueAtTime(783.99, ctx.currentTime); // G5
                osc.frequency.setValueAtTime(1046.50, ctx.currentTime + 0.06); // C6
                gain.gain.setValueAtTime(0.12, ctx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.18);
                osc.start(ctx.currentTime);
                osc.stop(ctx.currentTime + 0.18);
            }
        } catch (e) {
            // AudioContext may only start after a user interaction
        }
    }

    const OmniaPowerTools = {
        isOpen: false,
        selectedIndex: 0,
        filteredItems: [],
        assetsCache: null,
        assetsCacheTime: 0,
        barcodeBuffer: [],
        lastKeystrokeTime: 0,
        lastSelectedRowIndex: null,
        copilotDebounceTimer: null,

        // Initialisierung
        init() {
            this.injectStyles();
            this.buildPaletteDOM();
            this.setupGlobalHotkeys();
            this.setupBarcodeScannerWedge();
            this.setupTableErgonomics();
            this.injectAgentHubTopbarWidget();
            this.preloadAssets();
            console.log('⚡ Omnia Power Tools & KI-Agenten aktiv (Befehlspalette Ctrl+K, Barcode-Wedge, Agent Hub).');
        },

        // Cache the assets for an instant search
        async preloadAssets(force = false) {
            const now = Date.now();
            if (!force && this.assetsCache && (now - this.assetsCacheTime < 45000)) {
                return this.assetsCache;
            }
            try {
                const data = await Omnia.api.get('/api/it-assets/devices');
                this.assetsCache = data.devices || data.assets || [];
                this.assetsCacheTime = now;
                return this.assetsCache;
            } catch (e) {}
            return this.assetsCache || [];
        },

        // Global keyboard shortcuts
        setupGlobalHotkeys() {
            window.addEventListener('keydown', (e) => {
                const isTyping = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName) &&
                                 document.activeElement?.id !== 'omnia-palette-input' &&
                                 document.activeElement?.id !== 'topbar-search-input';

                // 1. Ctrl+K or Cmd+K: command palette
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                    e.preventDefault();
                    if (this.isOpen) this.closeCommandPalette();
                    else this.openCommandPalette();
                    return;
                }

                // 2. Escape: close everything
                if (e.key === 'Escape') {
                    if (this.isOpen) {
                        e.preventDefault();
                        this.closeCommandPalette();
                        return;
                    }
                    const modal = document.getElementById('modal-overlay');
                    if (modal && modal.style.display !== 'none') {
                        modal.style.display = 'none';
                        return;
                    }
                    if (typeof Omnia.nav.closeAllTopbarMenus === 'function') {
                        Omnia.nav.closeAllTopbarMenus();
                    }
                    this.clearTableSelection();
                    return;
                }

                if (isTyping) return;

                // 3. '?' (Shift + /): open the keyboard help
                if (e.key === '?' || (e.shiftKey && e.key === '/')) {
                    e.preventDefault();
                    this.openShortcutsModal();
                    return;
                }

                // 4. Alt + 1 ... Alt + 7: quick module switch
                if (e.altKey && e.key >= '1' && e.key <= '7') {
                    e.preventDefault();
                    const viewIndex = parseInt(e.key, 10);
                    const viewMap = {
                        1: ['monitor-struttura', t('nav_area_monitor_struttura_title')],
                        2: ['scanner-lan', t('nav_area_scanner_lan_title')],
                        3: ['infrastruttura-rete', t('nav_area_infrastruttura_rete_title')],
                        4: ['inventario-hardware', t('nav_area_inventario_hardware_title')],
                        6: ['manutenzione', t('nav_area_manutenzione_title')],
                        7: ['settings', t('nav_area_configurazione_title')]
                    };
                    const target = viewMap[viewIndex];
                    if (target && typeof loadView === 'function') {
                        playAudioFeedback('success');
                        loadView(target[0], target[1]);
                    }
                    return;
                }

                // 5. Ctrl+B: compact / expand the sidebar
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
                    e.preventDefault();
                    if (typeof Omnia.nav.toggleSidebarCompact === 'function') {
                        Omnia.nav.toggleSidebarCompact();
                    }
                    return;
                }

                // 6. Ctrl+S: save settings / state
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
                    e.preventDefault();
                    if (typeof window.triggerMenuAction === 'function') {
                        window.triggerMenuAction('save');
                    }
                    return;
                }

                // 7. Ctrl+N: add a new item
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
                    e.preventDefault();
                    if (typeof window.triggerMenuAction === 'function') {
                        window.triggerMenuAction('new');
                    }
                    return;
                }

                // 8. Ctrl+O: open a module / switcher
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') {
                    e.preventDefault();
                    if (typeof window.triggerMenuAction === 'function') {
                        window.triggerMenuAction('open');
                    }
                    return;
                }

                // 9. Ctrl+E: export (CSV / JSON)
                if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'e') {
                    e.preventDefault();
                    if (typeof window.triggerMenuAction === 'function') {
                        window.triggerMenuAction('save_as');
                    }
                    return;
                }

                // 10. Ctrl+,: application settings
                if ((e.ctrlKey || e.metaKey) && e.key === ',') {
                    e.preventDefault();
                    if (typeof window.triggerMenuAction === 'function') {
                        window.triggerMenuAction('preferences');
                    }
                    return;
                }

                // 11. Ctrl+Shift+P: printer assignment
                if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'p') {
                    e.preventDefault();
                    if (window.OmniaQuickTools && typeof window.OmniaQuickTools.openPrinterModal === 'function') {
                        window.OmniaQuickTools.openPrinterModal();
                    }
                    return;
                }
            });
        },

        // Hardware barcode / QR scanner wedge (detects fast key sequences < 45 ms)
        setupBarcodeScannerWedge() {
            window.addEventListener('keydown', (e) => {
                const now = performance.now();
                const interval = now - (this.lastKeystrokeTime || now);
                this.lastKeystrokeTime = now;

                if (e.key === 'Enter') {
                    if (this.barcodeBuffer.length >= 4) {
                        let totalDelta = 0;
                        for (let i = 1; i < this.barcodeBuffer.length; i++) {
                            totalDelta += (this.barcodeBuffer[i].time - this.barcodeBuffer[i - 1].time);
                        }
                        const avgDelta = totalDelta / (this.barcodeBuffer.length - 1);

                        if (avgDelta < 50) {
                            const barcode = this.barcodeBuffer.map(b => b.char).join('');
                            this.barcodeBuffer = [];
                            e.preventDefault();
                            this.handleScannedBarcode(barcode);
                            return;
                        }
                    }
                    this.barcodeBuffer = [];
                    return;
                }

                if (e.key && e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) {
                    if (interval > 150) {
                        this.barcodeBuffer = [];
                    }
                    this.barcodeBuffer.push({ char: e.key, time: now });
                }
            });
        },

        // Handles a scanned barcode
        async handleScannedBarcode(barcode) {
            console.log('📦 Hardware-Barcode erfasst:', barcode);
            playAudioFeedback('scan');

            const cleanCode = barcode.trim();
            if (typeof window.showToast === 'function') {
                window.showToast(`📦 ${t('power_tools.toast.barcode_scanned', { code: cleanCode })}`, 'info');
            }

            const assets = await this.preloadAssets(true);
            const match = assets.find(a =>
                (a.MAC_Address && a.MAC_Address.replace(/[:-]/g, '').toLowerCase() === cleanCode.replace(/[:-]/g, '').toLowerCase()) ||
                (a.IP_Address && a.IP_Address.trim() === cleanCode) ||
                (a.Nome && a.Nome.toLowerCase() === cleanCode.toLowerCase()) ||
                (String(a.ID) === cleanCode)
            );

            if (match) {
                this.openAssetQuickDetail(match);
                if (typeof window.showToast === 'function') {
                    window.showToast(`✓ ${t('power_tools.toast.device_identified', { name: match.Nome })}`, 'success');
                }
            } else {
                this.openCommandPalette(cleanCode);
            }
        },

        // Table ergonomics and Shift+Click range selection
        setupTableErgonomics() {
            document.addEventListener('click', (e) => {
                const tr = e.target.closest('.content-view table tbody tr');
                if (!tr) return;

                if (e.target.closest('button, a, input, select')) return;

                const tbody = tr.closest('tbody');
                if (!tbody) return;
                const rows = Array.from(tbody.querySelectorAll('tr'));
                const currentIndex = rows.indexOf(tr);

                if (e.shiftKey && this.lastSelectedRowIndex !== null) {
                    const start = Math.min(this.lastSelectedRowIndex, currentIndex);
                    const end = Math.max(this.lastSelectedRowIndex, currentIndex);
                    for (let i = start; i <= end; i++) {
                        rows[i].classList.add('omnia-row-selected');
                    }
                } else if (e.ctrlKey || e.metaKey) {
                    tr.classList.toggle('omnia-row-selected');
                    this.lastSelectedRowIndex = currentIndex;
                }

                this.updateBatchActionBar();
            });
        },

        // Updates the floating action bar for a multi-selection
        updateBatchActionBar() {
            const selectedRows = document.querySelectorAll('.content-view table tbody tr.omnia-row-selected');
            let bar = document.getElementById('omnia-batch-action-bar');

            if (selectedRows.length === 0) {
                if (bar) bar.style.display = 'none';
                return;
            }

            if (!bar) {
                bar = document.createElement('div');
                bar.id = 'omnia-batch-action-bar';
                bar.className = 'omnia-batch-bar glass-panel';
                document.body.appendChild(bar);
            }

            const count = selectedRows.length;
            bar.innerHTML = `
                <div class="batch-bar-info">
                    <span class="batch-count">${count}</span>
                    <span>${t('power_tools.batch.selected')}</span>
                </div>
                <div class="batch-bar-actions">
                    <button class="btn btn-sm" data-on-click="OmniaPowerTools.copySelectedIPs">${t('power_tools.batch.copy')}</button>
                    <button class="btn btn-sm" data-on-click="OmniaPowerTools.exportSelectedCSV">${t('power_tools.batch.export_csv')}</button>
                    <button class="btn btn-sm" data-on-click="OmniaPowerTools.clearTableSelection">✕ ${t('power_tools.batch.deselect')}</button>
                </div>
            `;
            bar.style.display = 'flex';
        },

        // Clears the table selection
        clearTableSelection() {
            document.querySelectorAll('.omnia-row-selected').forEach(r => r.classList.remove('omnia-row-selected'));
            this.lastSelectedRowIndex = null;
            const bar = document.getElementById('omnia-batch-action-bar');
            if (bar) bar.style.display = 'none';
        },

        // Copies the IPs of the selected rows to the clipboard
        copySelectedIPs() {
            const selected = document.querySelectorAll('.content-view table tbody tr.omnia-row-selected');
            const ips = [];
            selected.forEach(tr => {
                const text = tr.innerText;
                const ipMatch = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
                if (ipMatch) ips.push(ipMatch[0]);
            });
            if (ips.length > 0) {
                navigator.clipboard.writeText(ips.join('\n'));
                if (typeof window.showToast === 'function') {
                    window.showToast(t('power_tools.toast.ips_copied', { count: ips.length }), 'success');
                }
            } else {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('power_tools.toast.no_ips'), 'warning');
                }
            }
        },

        // Exports the selected rows as CSV with the full date
        exportSelectedCSV() {
            const selected = document.querySelectorAll('.content-view table tbody tr.omnia-row-selected');
            if (selected.length === 0) return;
            const nowTs = new Date().toISOString().replace('T', ' ').slice(0, 19);
            const headers = Array.from(document.querySelectorAll('.content-view table thead th')).map(th => csvCell(th.innerText.trim()));
            let csv = '\uFEFF';
            if (headers.length > 0) {
                csv += `"Datum_Uhrzeit",` + headers.join(',') + '\n';
            }
            selected.forEach(tr => {
                const cols = Array.from(tr.querySelectorAll('td')).map(td => csvCell(td.innerText.trim()));
                csv += `"${nowTs}",` + cols.join(',') + '\n';
            });
            const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
            const link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = `omnia_auswahl_${new Date().toISOString().slice(0, 10)}.csv`;
            link.click();
        },

        // Keyboard help modal
        openShortcutsModal() {
            const overlay = document.getElementById('modal-overlay');
            const content = document.getElementById('modal-content-area');
            if (!overlay || !content) return;

            content.innerHTML = `
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-10px us-mb-15px">
                    <h3 class="us-m-0 us-fs-1_2rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>⌨️</span>
                        <span>${t('power_tools.shortcuts.title')}</span>
                    </h3>
                    <button class="btn btn-sm" data-on-click="hideModalOverlay">✕</button>
                </div>
                <div class="shortcuts-grid us-d-grid us-gtc-1fr-1fr us-gap-16px us-fs-0_85rem">
                    <div>
                        <h4 class="us-c-fg-sky-600 us-mb-8px us-fs-0_9rem">${t('power_tools.shortcuts.nav_heading')}</h4>
                        <div class="shortcut-row"><kbd class="palette-kbd">Ctrl + K</kbd> <span>${t('power_tools.shortcuts.palette')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 1</kbd> <span>${t('power_tools.cmd.view_monitor.title')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 2</kbd> <span>${t('power_tools.shortcuts.lan_scanner')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 3</kbd> <span>${t('power_tools.cmd.view_infrastructure.title')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 4</kbd> <span>${t('power_tools.shortcuts.inventory')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 6</kbd> <span>${t('power_tools.shortcuts.maintenance')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Alt + 7</kbd> <span>${t('power_tools.shortcuts.settings')}</span></div>
                    </div>
                    <div>
                        <h4 class="us-c-fg-sky-600 us-mb-8px us-fs-0_9rem">${t('power_tools.shortcuts.actions_heading')}</h4>
                        <div class="shortcut-row"><kbd class="palette-kbd">${t('power_tools.shortcuts.shift_click_key')}</kbd> <span>${t('power_tools.shortcuts.range_select')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Ctrl + B</kbd> <span>${t('power_tools.shortcuts.sidebar')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">Ctrl+Shift+P</kbd> <span>${t('power_tools.shortcuts.printer')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">ESC</kbd> <span>${t('power_tools.shortcuts.escape')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">F11</kbd> <span>${t('power_tools.shortcuts.fullscreen')}</span></div>
                        <div class="shortcut-row"><kbd class="palette-kbd">${t('power_tools.shortcuts.barcode_key')}</kbd> <span>${t('power_tools.shortcuts.barcode')}</span></div>
                    </div>
                </div>
                <div class="us-mt-20px us-ta-right">
                    <button class="btn primary" data-on-click="hideModalOverlay">${t('power_tools.shortcuts.ok')}</button>
                </div>
            `;
            overlay.style.display = 'flex';
        },

        // Adds the "Agent Hub" widget to the topbar

        // Link / inject the CSS styles
        injectStyles() {
            if (document.getElementById('omnia-power-tools-styles') || document.getElementById('omnia-power-tools-css')) return;

            const link = document.createElement('link');
            link.id = 'omnia-power-tools-css';
            link.rel = 'stylesheet';
            link.href = `css/power_tools.css`;
            document.head.appendChild(link);
        }
    };

    window.OmniaPowerTools = window.OmniaPowerTools || {};
    Object.assign(window.OmniaPowerTools, OmniaPowerTools);

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => window.OmniaPowerTools.init());
    } else {
        window.OmniaPowerTools.init();
    }

})(window, document);
