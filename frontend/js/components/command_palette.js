// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Command Palette (Ctrl+K) & AI Copilot (/ai)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window, document) {
    'use strict';

    window.OmniaPowerTools = window.OmniaPowerTools || {};

    Object.assign(window.OmniaPowerTools, {
        buildPaletteDOM() {
            if (document.getElementById('omnia-command-palette-overlay')) return;

            const overlay = document.createElement('div');
            overlay.id = 'omnia-command-palette-overlay';
            overlay.className = 'omnia-palette-overlay';
            overlay.style.display = 'none';

            overlay.innerHTML = `
                <div class="omnia-palette-modal glass-panel">
                    <div class="omnia-palette-header">
                        <span class="omnia-palette-icon">⚡</span>
                        <input type="text" id="omnia-palette-input" class="omnia-palette-input"
                               placeholder="${window.escapeHTML(t('command_palette.input.placeholder'))}"
                               autocomplete="off" spellcheck="false">
                        <button type="button" class="omnia-palette-close-btn" data-on-click="OmniaPowerTools.closeCommandPalette" title="${window.escapeHTML(t('command_palette.input.close_title'))}">✕</button>
                    </div>
                    <div class="omnia-palette-tag-bar" id="omnia-palette-tag-bar">
                        <span class="palette-quick-tag" data-on-click="OmniaPowerTools.setFilterTag" data-args='["offline"]'>⚠️ Offline</span>
                        <span class="palette-quick-tag" data-on-click="OmniaPowerTools.setFilterTag" data-args='["online"]'>✓ Online</span>
                        <span class="palette-quick-tag" data-on-click="OmniaPowerTools.setFilterTag" data-args='["zebra"]'>🖨️ Zebra</span>
                        <span class="palette-quick-tag" data-on-click="OmniaPowerTools.setFilterTag" data-args='["toner"]'>💧 Toner</span>
                        <span class="palette-quick-tag" data-on-click="OmniaPowerTools.setFilterTag" data-args='[">"]'>${t('command_palette.tag.actions')}</span>
                        <span class="palette-quick-tag tag-copilot" data-on-click="OmniaPowerTools.setFilterTag" data-args='["/ask"]'>${t('command_palette.tag.assistant')}</span>
                    </div>
                    <div class="omnia-palette-body" id="omnia-palette-results">
                        <!-- Filled dynamically -->
                    </div>
                    <div class="omnia-palette-footer">
                        <div class="omnia-palette-hints">
                            <span><kbd class="palette-kbd">↑</kbd><kbd class="palette-kbd">↓</kbd> ${t('command_palette.hint.navigate')}</span>
                            <span><kbd class="palette-kbd">↵</kbd> ${t('command_palette.hint.run')}</span>
                            <span><kbd class="palette-kbd">ESC</kbd> ${t('close')}</span>
                            <span><kbd class="palette-kbd">?</kbd> ${t('command_palette.hint.keyboard_help')}</span>
                        </div>
                        <div class="omnia-palette-status" id="omnia-palette-item-count">${t('command_palette.status.ready')}</div>
                    </div>
                </div>
            `;

            // Clicks inside the palette must not close it (was an inline stopPropagation on the modal)
            overlay.addEventListener('click', (e) => {
                if (!e.target.closest('.omnia-palette-modal')) this.closeCommandPalette();
            });
            document.body.appendChild(overlay);

            const input = document.getElementById('omnia-palette-input');
            if (input) {
                input.addEventListener('input', (e) => this.handlePaletteInput(e.target.value));
                input.addEventListener('keydown', (e) => this.handlePaletteKeydown(e));
            }
        },

        // Static system commands and views
        async openCommandPalette(initialQuery = '') {
            this.buildPaletteDOM();
            const overlay = document.getElementById('omnia-command-palette-overlay');
            const input = document.getElementById('omnia-palette-input');
            if (!overlay || !input) return;

            this.isOpen = true;
            this.selectedIndex = 0;
            overlay.style.display = 'flex';
            input.value = initialQuery;

            await this.handlePaletteInput(initialQuery);

            setTimeout(() => {
                input.focus();
                if (initialQuery) {
                    input.setSelectionRange(initialQuery.length, initialQuery.length);
                }
            }, 50);
        },

        // Closes the command palette
        closeCommandPalette() {
            const overlay = document.getElementById('omnia-command-palette-overlay');
            if (overlay) {
                overlay.style.display = 'none';
            }
            this.isOpen = false;
        },

        // Quick filter tags
        setFilterTag(tag) {
            const input = document.getElementById('omnia-palette-input');
            if (!input) return;
            if (tag === '>') {
                input.value = '> ';
            } else if (tag === '/ask') {
                input.value = '/ask ';
            } else {
                input.value = tag + ' ';
            }
            input.focus();
            this.handlePaletteInput(input.value);
        },

        // Input handling (AI copilot and smart filters)
        async handlePaletteInput(rawQuery) {
            const query = (rawQuery || '').trim();
            const lowerQuery = query.toLowerCase();
            const commands = this.getStaticCommands();

            // 1. Rule assistant mode (/ask, /ai kept as an alias, or ?)
            if (query.startsWith('/ask') || query.startsWith('/ai') || query.startsWith('?') || query.startsWith('frage:')) {
                const prompt = query.replace(/^(\/ask|\/ai|\?|frage:)\s*/i, '').trim();
                if (prompt.length >= 3) {
                    this.renderCopilotThinking();
                    clearTimeout(this.copilotDebounceTimer);
                    this.copilotDebounceTimer = setTimeout(() => {
                        this.executeCopilotQuery(prompt);
                    }, 400);
                    return;
                }
            }

            const assets = await this.preloadAssets();
            let items = [];

            // 2. Actions only (prefix >)
            if (lowerQuery.startsWith('>') || lowerQuery.startsWith('cmd') || lowerQuery.startsWith('aktion')) {
                const sub = lowerQuery.replace(/^[>a-z\s]+/, '').trim();
                items = commands.filter(c => {
                    if (!sub) return true;
                    return c.title.toLowerCase().includes(sub) || c.subtitle.toLowerCase().includes(sub);
                });
            } else {
                // Filter the static commands
                const matchedCommands = commands.filter(c => {
                    if (!lowerQuery) return true;
                    return c.title.toLowerCase().includes(lowerQuery) ||
                           c.subtitle.toLowerCase().includes(lowerQuery) ||
                           (c.shortcut && c.shortcut.toLowerCase().includes(lowerQuery));
                });
                items.push(...matchedCommands);

                // Filter devices and assets
                if (assets && assets.length > 0) {
                    const matchedAssets = [];

                    for (const a of assets) {
                        const name = (a.Nome || '').toLowerCase();
                        const ip = (a.IP_Address || '').toLowerCase();
                        const mac = (a.MAC_Address || '').toLowerCase();
                        const tipo = (a.Tipo_Dispositivo || '').toLowerCase();
                        const dept = (a.Reparto || '').toLowerCase();
                        const status = (a.Stato_Connessione || '').toLowerCase();
                        const notes = (a.Note || '').toLowerCase();

                        let matches = false;

                        if (!lowerQuery) {
                            if (matchedAssets.length < 4) matches = true;
                        } else if (lowerQuery === 'offline' && status.includes('off')) {
                            matches = true;
                        } else if (lowerQuery === 'online' && status.includes('on')) {
                            matches = true;
                        } else if (lowerQuery === 'zebra' && (name.includes('zebra') || tipo.includes('zebra') || notes.includes('zebra'))) {
                            matches = true;
                        } else if (lowerQuery === 'toner' && (notes.includes('toner') || tipo.includes('stampante') || tipo.includes('drucker'))) {
                            matches = true;
                        } else if (name.includes(lowerQuery) || ip.includes(lowerQuery) || mac.includes(lowerQuery) || tipo.includes(lowerQuery) || dept.includes(lowerQuery)) {
                            matches = true;
                        }

                        if (matches) {
                            const isOffline = status.includes('off');
                            const assetIcon = (tipo.includes('stampante') || tipo.includes('drucker') || tipo.includes('zebra')) ? '🖨️'
                                            : tipo.includes('switch') ? '🖧'
                                            : tipo.includes('pc') ? '💻' : '📦';

                            matchedAssets.push({
                                id: `asset-${a.ID}`,
                                category: t('command_palette.asset.category'),
                                title: `${a.Nome} (${a.IP_Address || t('command_palette.asset.no_ip')})`,
                                subtitle: t('command_palette.asset.subtitle', {
                                    type: a.Tipo_Dispositivo || t('command_palette.asset.device_fallback'),
                                    area: a.Reparto || t('command_palette.asset.area_fallback'),
                                    mac: a.MAC_Address || 'N/D'
                                }),
                                icon: assetIcon,
                                badge: isOffline ? 'OFFLINE' : 'ONLINE',
                                badgeState: isOffline ? 'is-offline' : 'is-online',
                                action: () => {
                                    this.openAssetQuickDetail(a);
                                }
                            });
                        }
                        if (matchedAssets.length >= 15) break;
                    }

                    items.push(...matchedAssets);
                }
            }

            this.filteredItems = items;
            this.selectedIndex = 0;
            this.renderPaletteResults();
        },

        // AI copilot loading indicator
        renderCopilotThinking() {
            const container = document.getElementById('omnia-palette-results');
            const countEl = document.getElementById('omnia-palette-item-count');
            if (!container) return;

            const thinkingTitle = t('command_palette.ai.thinking_title');
            const thinkingSub = t('command_palette.ai.thinking_sub');

            if (countEl) countEl.innerText = t('command_palette.status.ai_working');
            container.innerHTML = `
                <div class="omnia-copilot-loading">
                    <span class="copilot-spinner">🤖</span>
                    <div class="us-fw-600 us-c-fg-sky-600 us-mt-10px">${thinkingTitle}</div>
                    <small class="us-c-fg-slate-500">${thinkingSub}</small>
                </div>
            `;
        },

        // Sends the AI copilot question to the backend (/api/ai/ask)
        async executeCopilotQuery(prompt) {
            try {
                const curLang = (window.currentLang || (typeof localStorage !== 'undefined' && localStorage.getItem('omnia_language')) || 'de').toLowerCase();
                const data = await Omnia.api.post('/api/ai/ask', { query: prompt, lang: curLang }).catch(err => {
                    if (err instanceof Omnia.api.ApiError && err.status > 0) throw new Error(t('command_palette.ai.unreachable'));
                    throw err;
                });
                this.renderCopilotResponse(data);
            } catch (err) {
                const container = document.getElementById('omnia-palette-results');
                if (container) {
                    container.innerHTML = `
                        <div class="omnia-palette-empty">
                            <span class="us-fs-2rem">⚠️</span>
                            <p class="us-fw-600 us-c-fg-red-600 us-mt-8px">${t('command_palette.ai.failed')}</p>
                            <small class="us-c-fg-slate-500">${window.escapeHTML(err.message)}</small>
                        </div>
                    `;
                }
            }
        },

        // Shows the AI copilot answer in the palette
        renderCopilotResponse(data) {
            const container = document.getElementById('omnia-palette-results');
            const countEl = document.getElementById('omnia-palette-item-count');
            if (!container) return;

            if (countEl) countEl.innerText = t('command_palette.status.ai_answer_ready');

            let actionBtnHtml = '';
            if (data.suggested_action === 'self_heal' && data.action_target) {
                actionBtnHtml = `
                    <button class="btn btn-sm primary" data-on-click="OmniaPowerTools.triggerSelfHealing" data-args="${window.escapeHTML(JSON.stringify([String(data.action_target)]))}">
                        ${t('command_palette.ai.start_self_heal', { target: window.escapeHTML(data.action_target) })}
                    </button>
                `;
            } else if (data.suggested_action === 'view_offline') {
                actionBtnHtml = `
                    <button class="btn btn-sm primary" data-on-click="closePaletteAndOpenOfflineInventory">
                        ${t('command_palette.ai.open_offline_devices')}
                    </button>
                `;
            } else if (data.suggested_action === 'configure_printers') {
                actionBtnHtml = `
                    <button class="btn btn-sm primary" data-on-click="closePaletteAndOpenPrinterModal">
                        ${t('command_palette.ai.open_printer_manager')}
                    </button>
                `;
            }

            container.innerHTML = `
                <div class="omnia-copilot-card">
                    <div class="copilot-card-header">
                        <span class="us-fs-1_25rem">🤖</span>
                        <strong class="us-c-fg-slate-900 us-fs-0_95rem">${window.escapeHTML(data.title || t('command_palette.ai.default_title'))}</strong>
                    </div>
                    <div class="copilot-card-body">
                        ${window.escapeHTML(data.answer || '').replace(/\n/g, '<br>').replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')}
                    </div>
                    ${actionBtnHtml ? `<div class="copilot-card-actions">${actionBtnHtml}</div>` : ''}
                </div>
            `;
        },

        // Runs self-healing
        async triggerSelfHealing(targetIp) {
            if (typeof window.showToast === 'function') {
                window.showToast(t('command_palette.self_heal.running', { target: targetIp }), 'info');
            }
            try {
                const result = await Omnia.api.post('/api/ai/self-heal', { target_ip: targetIp, device_type: 'Drucker' }).catch(Omnia.api.errorBody);
                playAudioFeedback('success');
                if (typeof window.showToast === 'function') {
                    window.showToast(result.message, result.recovered ? 'success' : 'warning');
                }
                this.closeCommandPalette();
                // Refresh the cache
                this.preloadAssets(true);
            } catch (e) {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('command_palette.self_heal.failed', { error: e.message }), 'error');
                }
            }
        },

        // Renders the result list in the palette
        renderPaletteResults() {
            const container = document.getElementById('omnia-palette-results');
            const countEl = document.getElementById('omnia-palette-item-count');
            if (!container) return;

            if (this.filteredItems.length === 0) {
                container.innerHTML = `
                    <div class="omnia-palette-empty">
                        <span class="us-fs-2rem">🔍</span>
                        <p class="us-mt-8px us-fw-600 us-c-fg-slate-600">${t('command_palette.empty.title')}</p>
                        <small class="us-c-fg-slate-400">${window.escapeHTML(t('command_palette.empty.hint'))}</small>
                    </div>
                `;
                if (countEl) countEl.innerText = t('command_palette.status.no_results');
                return;
            }

            if (countEl) countEl.innerText = t('command_palette.status.matches', { count: this.filteredItems.length });

            let html = '';
            let currentCat = '';

            this.filteredItems.forEach((item, index) => {
                if (item.category !== currentCat) {
                    currentCat = item.category;
                    html += `<div class="omnia-palette-group-title">${currentCat}</div>`;
                }

                const isSelected = index === this.selectedIndex;
                const badgeHtml = item.badge
                    ? `<span class="omnia-palette-item-badge omnia-palette-item-badge--solid ${escapeHTML(item.badgeState || '')}">${item.badge}</span>`
                    : (item.shortcut ? `<kbd class="palette-kbd">${item.shortcut}</kbd>` : '');

                html += `
                    <div class="omnia-palette-item ${isSelected ? 'active' : ''}"
                         data-index="${index}"
                         data-on-click="OmniaPowerTools.executePaletteItem" data-args="${window.escapeHTML(JSON.stringify([index]))}">
                        <span class="omnia-palette-item-icon">${item.icon || '⚡'}</span>
                        <div class="omnia-palette-item-content">
                            <div class="omnia-palette-item-title">${window.escapeHTML(item.title)}</div>
                            <div class="omnia-palette-item-sub">${window.escapeHTML(item.subtitle)}</div>
                        </div>
                        ${badgeHtml}
                    </div>
                `;
            });

            container.innerHTML = html;

            const activeEl = container.querySelector('.omnia-palette-item.active');
            if (activeEl) {
                activeEl.scrollIntoView({ block: 'nearest' });
            }
        },

        // Keyboard navigation in the palette
        handlePaletteKeydown(e) {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                if (this.filteredItems.length > 0) {
                    this.selectedIndex = (this.selectedIndex + 1) % this.filteredItems.length;
                    this.renderPaletteResults();
                }
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                if (this.filteredItems.length > 0) {
                    this.selectedIndex = (this.selectedIndex - 1 + this.filteredItems.length) % this.filteredItems.length;
                    this.renderPaletteResults();
                }
            } else if (e.key === 'Enter') {
                e.preventDefault();
                if (this.filteredItems[this.selectedIndex]) {
                    this.executePaletteItem(this.selectedIndex);
                }
            } else if (e.key === 'Escape') {
                e.preventDefault();
                this.closeCommandPalette();
            }
        },

        // Runs the selected entry
        executePaletteItem(index) {
            const item = this.filteredItems[index];
            if (!item) return;
            this.closeCommandPalette();
            playAudioFeedback('success');
            if (typeof item.action === 'function') {
                try {
                    item.action();
                } catch (err) {
                    console.error('Running the action failed:', err);
                }
            }
        },

        // Quick detail view of a device
        openAssetQuickDetail(asset) {
            if (typeof window.openAssetModal === 'function') {
                window.openAssetModal(asset);
                return;
            }
            const overlay = document.getElementById('modal-overlay');
            const content = document.getElementById('modal-content-area');
            if (!overlay || !content) return;

            const isOffline = (asset.Stato_Connessione || '').toLowerCase().includes('off');
            content.innerHTML = `
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-ln-slate-200 us-pb-10px us-mb-15px">
                    <h3 class="us-m-0 us-fs-1_15rem us-c-fg-slate-900 us-d-flex us-ai-center us-gap-8px">
                        <span>${window.escapeHTML(asset.Nome)}</span>
                        <span class="palette-asset-state ${isOffline ? 'is-offline' : 'is-online'}">
                            ${isOffline ? 'OFFLINE' : 'ONLINE'}
                        </span>
                    </h3>
                    <button class="btn btn-sm" data-on-click="hideModalOverlay">✕</button>
                </div>
                <div class="us-fs-0_88rem us-d-grid us-gtc-1fr-1fr us-gap-12px us-mb-18px">
                    <div><strong>${t('command_palette.detail.type')}</strong> ${window.escapeHTML(asset.Tipo_Dispositivo || '-')}</div>
                    <div><strong>${t('command_palette.detail.area')}</strong> ${window.escapeHTML(asset.Reparto || '-')}</div>
                    <div><strong>${t('command_palette.detail.ip')}</strong> <code>${window.escapeHTML(asset.IP_Address || '-')}</code></div>
                    <div><strong>${t('command_palette.detail.mac')}</strong> <code>${window.escapeHTML(asset.MAC_Address || '-')}</code></div>
                    <div><strong>${t('command_palette.detail.latency')}</strong> ${asset.Latenza_ms ? window.escapeHTML(asset.Latenza_ms) + ' ms' : 'N/D'}</div>
                    <div><strong>${t('command_palette.detail.snmp')}</strong> ${window.escapeHTML(asset.SNMP_Status || t('command_palette.status.ready'))}</div>
                </div>
                <div class="us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-p-10px us-r-6px us-fs-0_82rem us-mb-18px">
                    <strong>${t('command_palette.detail.notes')}</strong> ${window.escapeHTML(asset.Note || t('command_palette.detail.no_warnings'))}
                </div>
                <div class="us-d-flex us-gap-8px us-jc-flex-end">
                    ${isOffline && asset.IP_Address ? `<button class="btn" data-on-click="OmniaPowerTools.triggerSelfHealing" data-args="${window.escapeHTML(JSON.stringify([String(asset.IP_Address)]))}">Self-Healing</button>` : ''}
                    <button class="btn" data-on-click="copyPaletteAssetIp" data-args="${window.escapeHTML(JSON.stringify([String(asset.IP_Address || ''), t('command_palette.detail.ip_copied')]))}">${t('command_palette.detail.copy_ip')}</button>
                    ${asset.IP_Address ? `<a href="http://${window.escapeHTML(asset.IP_Address)}" target="_blank" class="btn us-td-none">Web-Interface</a>` : ''}
                    <button class="btn primary" data-on-click="hideOverlayAndOpenInventory">${t('command_palette.detail.open_in_inventory')}</button>
                </div>
            `;
            overlay.style.display = 'flex';
        },

        // Globale Tastenkombinationen (Hotkeys)

    });

    // Handlers referenced by data-on-click (CSP: no inline event handlers)
    window.closePaletteAndOpenOfflineInventory = function() {
        window.OmniaPowerTools.closeCommandPalette();
        window.openOfflineInventory();
    };
    window.closePaletteAndOpenPrinterModal = function() {
        window.OmniaPowerTools.closeCommandPalette();
        if (window.OmniaQuickTools) window.OmniaQuickTools.openPrinterModal();
    };
    window.copyPaletteAssetIp = function(ip, message) {
        navigator.clipboard.writeText(ip);
        if (window.showToast) window.showToast(message, 'success');
    };
    window.hideOverlayAndOpenInventory = function() {
        document.getElementById('modal-overlay').style.display = 'none';
        loadView('inventario-hardware');
    };

})(window, document);
