// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Network infrastructure view: 3D map of the known devices and the tab with
// threats, open services and known vulnerabilities per device (fleet_infra_metrics.js)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    let currentActiveTab = 'topology3d';
    let graphEngineInstance = null;
    let currentSearchTerm = '';
    let filterCrownJewelsOnly = false;

    async function renderInfrastrutturaReteView(content) {
        content = content || getAppContentArea();
        if (!content) return;

        // The 3D map of an earlier visit belongs to a container that is gone: without this reset,
        // opening the view on the metrics tab and switching to the map left the map empty
        if (graphEngineInstance) {
            graphEngineInstance.destroy();
            graphEngineInstance = null;
        }

        content.innerHTML = `
            <div class="infra-dark-container">
                <!-- Header: Omnia Network Infrastructure -->
                <div class="infra-header">
                    <div>
                        <div class="us-fs-0_72rem us-c-fg-sky-600 us-fw-700 us-tt-uppercase us-ls-0_5px us-mb-2px">
                            ${t('infra.header.breadcrumb')}
                        </div>
                        <h1 class="infra-title">
                            ${t('infra.header.title')}
                        </h1>
                        <div class="infra-subline">
                            ${t('infra.header.subtitle')}
                        </div>
                    </div>
                </div>

                <!-- Global Search & Filters -->
                <div class="infra-filter-bar">
                    <div class="us-d-flex us-ai-center us-gap-8px us-f-1 us-maxw-480px">
                        <span class="us-c-fg-sky-600 us-fs-0_95rem">🔍</span>
                        <input type="text" id="infra-global-search" placeholder="${t('infra.search.placeholder')}" data-on-input="OmniaInfraOrchestrator.onSearchChange" data-args='["$value"]'>
                    </div>

                    <div class="us-d-flex us-ai-center us-gap-8px">
                        <button class="infra-hud-btn" id="infra-crown-btn" data-on-click="OmniaInfraOrchestrator.toggleCrownJewels">
                            ${t('infra.search.critical_only')}
                        </button>
                    </div>
                </div>

                <!-- Shown when Omnia may not apply the firewall (honest_quarantine.js) -->
                <div id="infra-enforcement-banner"></div>

                <!-- Functional Section Tabs -->
                <div class="infra-nav-tabs">
                    <button class="infra-tab-btn ${currentActiveTab === 'topology3d' ? 'active' : ''}" data-on-click="OmniaInfraOrchestrator.switchTab" data-args='["topology3d"]'>
                        ${t('infra.section.topology')}
                    </button>
                    <button class="infra-tab-btn ${currentActiveTab === 'threats' ? 'active' : ''}" data-on-click="OmniaInfraOrchestrator.switchTab" data-args='["threats"]'>
                        ${t('infra.section.threats_metrics')}
                    </button>
                </div>

                <!-- Tab 1: 3D Topology Viewport -->
                <div id="infra-tab-topology" class="infra-tab-topology${currentActiveTab === 'topology3d' ? '' : ' u-hide'}">
                    <div class="infra-canvas-wrapper" id="infra-3d-canvas-container">
                        <!-- 3D WebGL Canvas rendered by ForceGraph3D -->
                    </div>
                    <p class="infra-empty-state" id="infra-empty-state" hidden>${t('riordino_d.infra_no_data')}</p>
                </div>

                <!-- Tab 2: Threat Monitoring & Metrics -->
                <div id="infra-tab-metrics"${currentActiveTab === 'threats' ? '' : ' class="u-hide"'}>
                    <div id="infra-metrics-subview-container"></div>
                </div>
            </div>
        `;

        if (window.OmniaEnforcement) window.OmniaEnforcement.renderBanner('infra-enforcement-banner');

        // Initialize 3D Engine & HUD
        if (currentActiveTab === 'topology3d') {
            init3DEngine();
        } else {
            renderMetricsTab();
        }
    }

    function init3DEngine() {
        // 3D libraries are loaded on first use, then this function runs again
        if (typeof window.ForceGraph3D !== 'function' && typeof window.ensure3DLibraries === 'function') {
            window.ensure3DLibraries().then(init3DEngine).catch(err => {
                console.warn('[OmniaInfra] 3D libraries could not be loaded:', err);
            });
            return;
        }
        const container = document.getElementById('infra-3d-canvas-container');
        if (!container) return;

        // No nodes until the server answers: never a made-up network
        const data = filterData([], []);

        graphEngineInstance = new Omnia.fleet.InfraGraphEngine('infra-3d-canvas-container', {
            onNodeSelect: (node) => {
                if (window.OmniaInfraDrawer) {
                    window.OmniaInfraDrawer.openDrawer(node);
                }
            },
            onNodeContextMenu: (node, event) => {
                if (window.OmniaInfraHud) {
                    window.OmniaInfraHud.showContextMenu(node, event);
                }
            }
        });

        graphEngineInstance.init(data);

        // HUD (toolbar, legend, context menu) and the device panel
        if (window.OmniaInfraHud) {
            window.OmniaInfraHud.attach(graphEngineInstance);
            window.OmniaInfraHud.renderOverlay(container, graphEngineInstance);
        }

        if (window.OmniaInfraDrawer) {
            window.OmniaInfraDrawer.renderDrawer(container);
        }

        // Asynchronously synchronize real network devices from SQLite database and live LAN scan
        if (Omnia.fleet.infraData && typeof Omnia.fleet.infraData.fetchLiveNetworkData === 'function') {
            Omnia.fleet.infraData.fetchLiveNetworkData().then(liveData => {
                const hasNodes = !!(liveData && liveData.nodes && liveData.nodes.length > 0);
                const emptyState = document.getElementById('infra-empty-state');
                if (emptyState) emptyState.hidden = hasNodes;
                if (hasNodes && graphEngineInstance) {
                    const filtered = filterData(liveData.nodes, liveData.links);
                    graphEngineInstance.updateData(filtered);
                    if (window.OmniaInfraHud) window.OmniaInfraHud.updateStyleFallback();
                    setTimeout(() => {
                        if (graphEngineInstance && typeof graphEngineInstance.centerGraph === 'function') {
                            graphEngineInstance.centerGraph(600);
                        }
                    }, 400);
                }
            }).catch(err => {
                console.warn('[OmniaInfra] Live network data could not be loaded:', err);
            });
        }
    }

    function renderMetricsTab() {
        const container = document.getElementById('infra-metrics-subview-container');
        if (container && Omnia.fleet.infraMetrics) {
            Omnia.fleet.infraMetrics.render(container);
        }
    }

    function filterData(nodes, links) {
        let filteredNodes = nodes;
        if (filterCrownJewelsOnly) {
            filteredNodes = filteredNodes.filter(n => n.isCrownJewel);
        }
        if (currentSearchTerm) {
            const term = currentSearchTerm.toLowerCase().trim();
            if (term.startsWith('port:')) {
                const portNum = parseInt(term.replace('port:', ''), 10);
                filteredNodes = filteredNodes.filter(n => n.ports && n.ports.includes(portNum));
            } else {
                filteredNodes = filteredNodes.filter(n => 
                    (n.hostname && n.hostname.toLowerCase().includes(term)) ||
                    (n.ip && n.ip.includes(term)) ||
                    (n.mac && n.mac.toLowerCase().includes(term)) ||
                    (n.typeLabel && n.typeLabel.toLowerCase().includes(term))
                );
            }
        }
        const nodeIds = new Set(filteredNodes.map(n => n.id));
        const filteredLinks = links.filter(l => {
            const s = typeof l.source === 'object' ? l.source.id : l.source;
            const t = typeof l.target === 'object' ? l.target.id : l.target;
            return nodeIds.has(s) && nodeIds.has(t);
        });
        return { nodes: filteredNodes, links: filteredLinks };
    }

    const Orchestrator = {
        switchTab(tab) {
            currentActiveTab = tab;
            const tabTopo = document.getElementById('infra-tab-topology');
            const tabMetr = document.getElementById('infra-tab-metrics');
            if (tabTopo) tabTopo.style.display = tab === 'topology3d' ? 'flex' : 'none';
            if (tabMetr) tabMetr.style.display = tab === 'threats' ? 'block' : 'none';

            document.querySelectorAll('.infra-tab-btn').forEach(btn => {
                const isActive = (btn.getAttribute('data-args') || '').includes(`"${tab}"`);
                btn.classList.toggle('active', isActive);
            });

            if (tab === 'threats') {
                renderMetricsTab();
            } else if (!graphEngineInstance) {
                init3DEngine();
            } else {
                setTimeout(() => {
                    if (graphEngineInstance && typeof graphEngineInstance.centerGraph === 'function') {
                        graphEngineInstance.centerGraph(500);
                    }
                }, 100);
            }
        },

        onSearchChange(term) {
            currentSearchTerm = term;
            if (graphEngineInstance) {
                const graph = Omnia.fleet.infraData.getCurrentGraph();
                const data = filterData(graph.nodes, graph.links);
                graphEngineInstance.updateData(data);
            }
        },

        toggleCrownJewels() {
            filterCrownJewelsOnly = !filterCrownJewelsOnly;
            const btn = document.getElementById('infra-crown-btn');
            if (btn) btn.classList.toggle('active', filterCrownJewelsOnly);
            if (graphEngineInstance) {
                const graph = Omnia.fleet.infraData.getCurrentGraph();
                const data = filterData(graph.nodes, graph.links);
                graphEngineInstance.updateData(data);
            }
        }
    };

    window.renderInfrastrutturaReteView = renderInfrastrutturaReteView;
    window.OmniaInfraOrchestrator = Orchestrator;
})(window);
