// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
/**
 * Omnia Enterprise - Server Monitoring & Supervision Module
 * Inspired by SysGauge architecture, tailored for high-security proactive operations.
 *
 * CRITICAL DESIGN DIRECTIVE:
 * - NO LOGOS, ICONS, SVGS OR EMOJIS ON ANY BUTTONS.
 * - All buttons are strictly text-only with crisp, accessible typography.
 * - Top toolbar (Area 1) completely eliminated.
 * - Areas 2-13 implemented with SVG dynamic charts, gauges, and real-time counters.
 */

(function () {
    // used only in this module
    let fetchServerNodes, renderProactiveAlerts, renderServerWorkspace;
    'use strict';

    const { mountInventory, renderAutomationDetail, renderBackupDetail, renderDiskDetail, renderHardwareDetail, renderMemoryDetail, renderNetworkDetail, renderSecurityDetail, renderServicesDetail, renderStatusBar, renderSysGaugeOverview } = Omnia.serverMonitor;

    let _telemetryInterval = null;
    let _isPaused = false;
    let _activeTab = 'sysgauge'; // sysgauge, hardware, memory, disk, network, services, security, backup, automation
    let _cachedMetrics = null;
    let _activeServerId = 'local';
    let _isNocWallboard = false;
    let _serverNodes = [];
    // the node whose "Ports & software" tab is mounted: it is not rebuilt on every poll
    let _inventoryShownFor = null;


    // serverId: the node to show (session 20b-srv: opened from the overview of every server)
    window.renderServerMonitorView = async function (container, serverId) {
        if (!container) return;
        if (typeof serverId === 'string' && serverId) _activeServerId = serverId;

        _inventoryShownFor = null;
        // Clear existing interval if any
        if (_telemetryInterval) {
            clearInterval(_telemetryInterval);
            _telemetryInterval = null;
        }

        container.innerHTML = `
            <div class="server-monitor-wrapper ${_isNocWallboard ? 'noc-wallboard-active' : ''} us-p-16px-20px us-ff-font-sans">
                <!-- Header / Controls: STRICTLY NO LOGOS OR ICONS ON BUTTONS -->
                <div class="us-d-flex us-jc-space-between us-ai-center us-mb-16px us-fwr-wrap us-gap-12px">
                    <div>
                        <div class="us-d-flex us-ai-center us-gap-12px us-fwr-wrap">
                            <h1 class="us-fs-1_45rem us-fw-800 us-c-text-primary us-m-0 us-ls-0_5px">
                                ${t('server_supervision_title')}
                            </h1>
                            <!-- Multi-Server Selector -->
                            <div class="us-d-inline-flex us-ai-center us-gap-6px us-bg-bg-slate-50 us-b-1px-solid-ln-slate-300 us-r-6px us-p-4px-8px">
                                <span class="us-fs-0_74rem us-fw-700 us-c-fg-slate-500 us-tt-uppercase">${t('server_node_label')}</span>
                                <select id="server-node-select" data-on-change="selectServerNode" data-args='["$value"]' class="us-b-none us-bg-transparent us-fs-0_82rem us-fw-700 us-c-fg-slate-900 us-cur-pointer us-outline-none">
                                    <option value="local">${t('server_node_local')}</option>
                                </select>
                                <span id="server-node-status-badge" class="us-d-inline-block us-p-2px-6px us-r-4px us-fs-0_72rem us-fw-700 us-bg-bg-green-100 us-c-fg-green-800">${t('server_status_online')}</span>
                            </div>
                        </div>
                        <p class="us-fs-0_85rem us-c-text-secondary us-m-4px-0-0-0">
                            ${t('server_supervision_desc')}
                        </p>
                    </div>

                    <!-- Action Buttons: Clean text-only buttons without any icons or logos -->
                    <div class="us-d-flex us-gap-8px us-ai-center us-fwr-wrap">
                        ${Omnia.serversOverview ? `<button id="server-btn-all-servers" class="btn server-all-servers-btn" data-on-click="Omnia.serversOverview.back">${escapeHTML(t('servers_overview.back'))}</button>` : ''}
                        <button id="server-btn-connect-remote" class="btn btn-primary" data-requires="admin" data-on-click="openConnectRemoteServerModal">
                            ${t('server_btn_connect_remote')}
                        </button>
                        <button id="server-btn-wallboard-toggle" class="btn" data-on-click="toggleNocWallboardMode">
                            ${t('server_btn_wallboard_toggle')}
                        </button>
                        <button id="server-btn-test-alert" class="btn" data-requires="admin" data-on-click="sendDiagnosticTestAlert">
                            ${t('server_btn_test_alert')}
                        </button>
                        <button id="server-btn-refresh" class="btn" data-on-click="fetchServerTelemetry" data-args='[true]'>
                            ${t('server_btn_refresh')}
                        </button>
                        <button id="server-btn-pause-toggle" class="btn" data-on-click="toggleServerPause">
                            ${t('server_btn_pause')}
                        </button>
                        <button id="server-btn-clean-disk" class="btn server-local-only" data-requires="admin" data-on-click="triggerServerDiskCleanup">
                            ${t('server_btn_cleanup_disk')}
                        </button>
                        <button id="server-btn-test-backup" class="btn server-local-only" data-requires="admin" data-on-click="triggerServerTestRestore">
                            ${t('server_btn_test_backup')}
                        </button>
                    </div>
                </div>

                <!-- Proactive Alarms Banner -->
                <div id="server-proactive-alerts-container" class="us-mb-14px"></div>

                <!-- Layout Split: Left Sub-Menu (Area 2) + Main Workspace (Areas 3-13) -->
                <div class="us-d-flex us-gap-16px us-ai-flex-start us-minh-600px">
                    <!-- Area 2: Left Sub-Navigation Rail (Text-only items, no logos) -->
                    <div class="sysgauge-sidebar-nav us-w-220px us-flex-shrink-0 us-bg-bg-card us-b-1px-solid-border-color us-r-8px us-p-10px-8px us-sh-0-1px-3px-rgba-0-0-0-0_04">
                        <div class="us-fs-0_72rem us-fw-800 us-c-fg-slate-400 us-tt-uppercase us-ls-0_6px us-p-6px-10px us-mb-4px">
                            ${t('server_areas_header')}
                        </div>
                        <div class="us-d-flex us-fd-column us-gap-2px">
                            ${renderSubNavBtn('sysgauge', t('server_tab_sysgauge'), true)}
                            ${renderSubNavBtn('hardware', t('server_tab_hardware'))}
                            ${renderSubNavBtn('memory', t('server_tab_memory'))}
                            ${renderSubNavBtn('disk', t('server_tab_disk'))}
                            ${renderSubNavBtn('network', t('server_tab_network'))}
                            ${renderSubNavBtn('services', t('server_tab_services'))}
                            ${renderSubNavBtn('inventory', t('server_tab_inventory'))}
                            ${renderSubNavBtn('security', t('server_tab_security'))}
                            ${renderSubNavBtn('backup', t('server_tab_backup'))}
                            ${renderSubNavBtn('automation', t('server_tab_automation'))}
                            ${renderSubNavBtn('history', t('server_history.tab'))}
                        </div>
                    </div>

                    <!-- Main Dynamic Content Workspace -->
                    <div id="server-subview-workspace" class="us-f-1 us-minw-0">
                        <!-- Rendered by renderServerWorkspace() -->
                        <div class="us-p-40px us-ta-center us-c-text-secondary">
                            ${t('loading_in_progress')}
                        </div>
                    </div>
                </div>

                <!-- SysGauge Bottom Status Bar -->
                <div id="server-status-bar-container"></div>
            </div>
        `;

        // Load initial metrics and start polling
        await window.fetchServerTelemetry(false);
        _telemetryInterval = setInterval(() => {
            // the page was left: stop polling
            if (!document.querySelector('.server-monitor-wrapper')) {
                clearInterval(_telemetryInterval);
                _telemetryInterval = null;
                return;
            }
            if (!_isPaused) {
                window.fetchServerTelemetry(false);
            }
        }, 2000);
    };

    function renderSubNavBtn(tabKey, label, isFirst = false) {
        const isActive = _activeTab === tabKey;
        // Text-only button, no logos or icons
        return `
            <button class="btn btn-ghost btn-choice sysgauge-nav-item" aria-pressed="${isActive ? 'true' : 'false'}"
                    data-on-click="switchServerTab" data-args="${escapeHTML(JSON.stringify([tabKey]))}" 
                    id="sysgauge-nav-${tabKey}">
                ${label}
            </button>
        `;
    }

    window.switchServerTab = function (tabKey) {
        _activeTab = tabKey;
        document.querySelectorAll('.sysgauge-nav-item').forEach(el => {
            el.setAttribute('aria-pressed', el.id === `sysgauge-nav-${tabKey}` ? 'true' : 'false');
        });
        renderServerWorkspace();
    };

    window.toggleServerPause = function () {
        _isPaused = !_isPaused;
        const btn = document.getElementById('server-btn-pause-toggle');
        if (btn) {
            btn.textContent = _isPaused 
                ? t('server_btn_resume')
                : t('server_btn_pause');
            btn.setAttribute('aria-pressed', _isPaused ? 'true' : 'false');
        }
    };

    fetchServerNodes = async function () {
        try {
            const data = await Omnia.api.get('/api/server/nodes', { orNull: true });
            if (!data) return;
            if (data && data.nodes) {
                _serverNodes = data.nodes;
                const selectEl = document.getElementById('server-node-select');
                if (selectEl) {
                    const currentVal = _activeServerId;
                    const lblOnline = t('server_status_online');
                    const lblOffline = t('server_status_offline');
                    selectEl.innerHTML = _serverNodes.map(n => {
                        let displayName = n.name;
                        if (n.id === 'local') {
                            displayName = typeof t === 'function' ? t('server_node_local') : n.name;
                        }
                        const isOnline = n.status === 'online';
                        return `
                            <option value="${escapeHTML(n.id)}" ${n.id === currentVal ? 'selected' : ''}>
                                ${escapeHTML(displayName)} (${isOnline ? lblOnline : lblOffline})
                            </option>
                        `;
                    }).join('');
                }
                const activeNode = _serverNodes.find(n => n.id === _activeServerId);
                const badge = document.getElementById('server-node-status-badge');
                if (badge && activeNode) {
                    const isOnline = activeNode.status === 'online';
                    const lblOnline = t('server_status_online');
                    const lblOffline = t('server_status_offline');
                    badge.textContent = isOnline ? lblOnline : lblOffline;
                    badge.style.background = isOnline ? 'var(--bg-green-100)' : 'var(--bg-red-100)';
                    badge.style.color = isOnline ? 'var(--fg-green-800)' : 'var(--fg-red-800)';
                }
            }
        } catch (e) {
            console.warn('fetchServerNodes error:', e);
        }
    };

    window.selectServerNode = function (nodeId) {
        _activeServerId = nodeId;
        window.fetchServerTelemetry(true);
    };

    window.fetchServerTelemetry = async function (showToastFeedback = false) {
        try {
            await fetchServerNodes();
            const data = await Omnia.api.get(`/api/server/metrics?server_id=${encodeURIComponent(_activeServerId)}`).catch(err => {
                if (err instanceof Omnia.api.ApiError && err.status > 0) throw new Error(t('server.monitor.metrics_error'));
                throw err;
            });
            _cachedMetrics = data;
            // the actions act on the Omnia server only: hidden while a remote server is shown
            const wrapper = document.querySelector('.server-monitor-wrapper');
            if (wrapper) wrapper.classList.toggle('server-remote-node', _activeServerId !== 'local');

            renderProactiveAlerts(data.proactive_alarms || []);
            renderServerWorkspace();
            const barContainer = document.getElementById('server-status-bar-container');
            if (barContainer) {
                barContainer.innerHTML = renderStatusBar(data);
            }

            if (showToastFeedback && typeof window.showToast === 'function') {
                let sName = data.server_node?.name || data.server_info?.hostname || 'Server';
                if (_activeServerId === 'local') {
                    sName = typeof t === 'function' ? t('server_node_local') : sName;
                }
                const toastTpl = t('server_telemetry_updated');
                window.showToast(toastTpl.replace('{name}', sName), 'info');
            }
        } catch (err) {
            console.error('Server telemetry error:', err);
            if (showToastFeedback && typeof window.showToast === 'function') {
                const errMsg = typeof t === 'function' ? (tOpt('server_contact_error') || 'Server unerreichbar: ') + err.message : 'Impossibile contattare il server: ' + err.message;
                window.showToast(errMsg, 'error');
            }
        }
    };

    renderProactiveAlerts = function (alarms) {
        const container = document.getElementById('server-proactive-alerts-container');
        if (!container) return;

        if (!alarms || alarms.length === 0) {
            container.innerHTML = '';
            return;
        }

        let html = '';
        alarms.forEach(al => {
            const isCrit = al.severity === 'CRITICAL';

            let title = al.title;
            let message = al.message;
            if (al.type === 'SERVER_OFFLINE') {
                title = typeof t === 'function' ? t('server_alarm_offline_title') : al.title;
                message = typeof t === 'function' ? t('server_alarm_offline_desc') : al.message;
            } else if (al.type === 'DISK_SATURATION') {
                title = typeof t === 'function' ? t('server_alarm_disk_title') : al.title;
                message = typeof t === 'function' ? t('server_alarm_disk_desc') : al.message;
            } else if (al.type === 'CPU_SPIKE') {
                title = typeof t === 'function' ? t('server_alarm_orphan_title') : al.title;
                message = typeof t === 'function' ? t('server_alarm_orphan_desc') : al.message;
            } else if (al.type === 'MEMORY_SATURATION') {
                title = typeof t === 'function' ? t('server_alarm_mem_title') : al.title;
                message = typeof t === 'function' ? t('server_alarm_mem_desc') : al.message;
            } else if (al.type === 'SECURITY_BRUTE_FORCE') {
                title = typeof t === 'function' ? t('server_alarm_sec_title') : al.title;
                message = typeof t === 'function' ? t('server_alarm_sec_desc') : al.message;
            }

            html += `
                <div class="srv-alarm-row${isCrit ? ' is-critical' : ''}">
                    <div>
                        <strong class="srv-alarm-title">${escapeHTML(title)}:</strong>
                        <span class="srv-alarm-msg">${escapeHTML(message)}</span>
                    </div>
                    <div>
                        ${renderProactiveActionBtn(al.action_recommended)}
                    </div>
                </div>
            `;
        });
        container.innerHTML = html;
    };

    function renderProactiveActionBtn(action) {
        // Buttons must NOT contain icons/logos
        if (action === 'cleanup_disk') {
            const lbl = t('server_action_clean_now');
            return `<button class="btn btn-danger btn-sm server-local-only" data-requires="admin" data-on-click="triggerServerDiskCleanup">${lbl}</button>`;
        } else if (action === 'kill_orphan') {
            const lbl = t('server_action_isolate_proc');
            return `<button class="btn btn-sm server-local-only" data-on-click="switchServerTab" data-args='["services"]'>${lbl}</button>`;
        } else if (action === 'review_security') {
            const lbl = t('server_action_analyze_threats');
            return `<button class="btn btn-sm" data-on-click="switchServerTab" data-args='["security"]'>${lbl}</button>`;
        } else if (action === 'reconnect_server' || action === 'check_network') {
            const lbl = t('server_action_reconnect');
            return `<button class="btn btn-sm" data-requires="admin" data-on-click="openConnectRemoteServerModal">${lbl}</button>`;
        }
        return '';
    }

    // Dynamic Sub-View Dispatcher
    renderServerWorkspace = function () {
        const workspace = document.getElementById('server-subview-workspace');
        if (!workspace || !_cachedMetrics) return;

        if (_activeTab === 'inventory') {
            if (_inventoryShownFor !== _activeServerId) {
                _inventoryShownFor = _activeServerId;
                mountInventory(workspace, _cachedMetrics);
            }
            return;
        }
        _inventoryShownFor = null;
        if (_activeTab === 'sysgauge') {
            workspace.innerHTML = renderSysGaugeOverview(_cachedMetrics);
        } else if (_activeTab === 'hardware') {
            workspace.innerHTML = renderHardwareDetail(_cachedMetrics);
        } else if (_activeTab === 'memory') {
            workspace.innerHTML = renderMemoryDetail(_cachedMetrics);
        } else if (_activeTab === 'disk') {
            workspace.innerHTML = renderDiskDetail(_cachedMetrics);
        } else if (_activeTab === 'network') {
            workspace.innerHTML = renderNetworkDetail(_cachedMetrics);
        } else if (_activeTab === 'services') {
            workspace.innerHTML = renderServicesDetail(_cachedMetrics);
        } else if (_activeTab === 'security') {
            workspace.innerHTML = renderSecurityDetail(_cachedMetrics);
        } else if (_activeTab === 'backup') {
            workspace.innerHTML = renderBackupDetail(_cachedMetrics);
        } else if (_activeTab === 'automation') {
            workspace.innerHTML = renderAutomationDetail(_cachedMetrics);
        } else if (_activeTab === 'history') {
            Omnia.serverHistory.mount(workspace, 'node', _activeServerId);
        }
    };

    // View 1: SysGauge Overview (Areas 3, 4, Right Gauge, Areas 5-13)

    window.toggleNocWallboardMode = function () {
        _isNocWallboard = !_isNocWallboard;
        const wrapper = document.querySelector('.server-monitor-wrapper');
        const btn = document.getElementById('server-btn-wallboard-toggle');
        if (wrapper) {
            if (_isNocWallboard) {
                wrapper.classList.add('noc-wallboard-active');
                if (btn) {
                    btn.textContent = t('server_btn_wallboard_deactivate');
                    btn.setAttribute('aria-pressed', 'true');
                }
                if (typeof window.showToast === 'function') {
                    window.showToast(t('server_toast_wallboard_active'), 'info');
                }
            } else {
                wrapper.classList.remove('noc-wallboard-active');
                if (btn) {
                    btn.textContent = t('server_btn_wallboard_toggle');
                    btn.setAttribute('aria-pressed', 'false');
                }
            }
        }
    };

    // Dispatch a test alert diagnostic

})();
