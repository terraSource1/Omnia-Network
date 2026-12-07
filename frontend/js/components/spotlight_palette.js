// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia-Network - Universal Spotlight Command Palette (Ctrl+K)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    Omnia.spotlight = Omnia.spotlight || {};
    Omnia.crawler = Omnia.crawler || {};
    let spotlightEl = null;
    let inputEl = null;
    let resultsEl = null;
    let selectedIndex = 0;
    let currentResults = [];
    let cachedDevices = [];

    // Static Navigation Modules (Global Enterprise Platform)
    function getCoreViews() {
        return [
            { id: 'monitor-struttura', icon: '🗺️', title: t('spotlight.view.structure.title'), desc: t('spotlight.view.structure.desc'), category: t('spotlight.category.views') },
            { id: 'scanner-lan', icon: '📡', title: t('spotlight.view.lan_scanner.title'), desc: t('spotlight.view.lan_scanner.desc'), category: t('spotlight.category.views') },
            { id: 'infrastruttura-rete', icon: '🌐', title: t('spotlight.view.network.title'), desc: t('spotlight.view.network.desc'), category: t('spotlight.category.views') },
            { id: 'inventario-hardware', icon: '💻', title: t('spotlight.view.inventory.title'), desc: t('spotlight.view.inventory.desc'), category: t('spotlight.category.views') },
            { id: 'manutenzione', icon: '🔧', title: t('spotlight.view.maintenance.title'), desc: t('spotlight.view.maintenance.desc'), category: t('spotlight.category.views') },
            { id: 'server', icon: '', title: t('spotlight.view.server.title'), desc: t('spotlight.view.server.desc'), category: t('spotlight.category.views') },
            { id: 'settings', icon: '⚙️', title: t('spotlight.view.settings.title'), desc: t('spotlight.view.settings.desc'), category: t('spotlight.category.views') }
        ];
    }

    // Quick Tool Actions
    function getQuickActions() {
        return [
            { title: t('spotlight.action.security.title'), icon: '🛡️', desc: t('spotlight.action.security.desc'), action: () => Omnia.crawler.open && Omnia.crawler.open('fingerprint'), category: t('spotlight.category.actions') },
            { title: t('spotlight.action.backup.title'), icon: '🛡️', desc: t('spotlight.action.backup.desc'), action: () => window.openBackupRecoveryModal ? window.openBackupRecoveryModal('export') : (window.triggerMenuAction && window.triggerMenuAction('backup_db')), category: t('spotlight.category.actions') },
            { title: t('spotlight.action.report.title'), icon: '📄', desc: t('spotlight.action.report.desc'), action: () => window.open('/api/security/report/pdf', '_blank'), category: t('spotlight.category.actions') },
            // the real ping sweep of every node: POST /api/it-assets/ping-now (views/it_assets_monitor.js)
            { title: t('spotlight.action.ping.title'), icon: '⚡', desc: t('spotlight.action.ping.desc'), action: () => { if (typeof loadView === 'function') loadView('infrastruttura-rete', t('spotlight.intent.network')); setTimeout(() => typeof window.runFullPingDiagnostics === 'function' && window.runFullPingDiagnostics(), 400); }, category: t('spotlight.category.actions') },
            { title: t('spotlight.action.tour.title'), icon: '❓', desc: t('spotlight.action.tour.desc'), action: () => window.OmniaTour && window.OmniaTour.start(), category: t('spotlight.category.help') }
        ];
    }

    // Natural Language / Semantic Intent Rules (100% In-Browser, zero latency)
    const INTENT_RULES = [
        { keywords: ['crawl', 'spider', 'web scan', 'fingerprint', 'cisa', 'cve feed', 'scraper', 'perimeter', 'schwachstell'], customAction: () => Omnia.crawler.open && Omnia.crawler.open('fingerprint') },
        { keywords: ['server', 'sysgauge', 'supervisione', 'telemetria', 'cpu', 'ram', 'hardware', 'disco', 'smart', 'speicher'], targetView: 'server', targetName: 'Server' },
        { keywords: ['mulett', 'stapler', 'corsia', 'carrell', 'picking', 'halle', 'gang'], targetView: 'monitor-struttura', targetNameKey: 'spotlight.intent.structure' },
        { keywords: ['antenna', 'wifi', 'access point', 'ap', 'router', 'switch', 'topolog', 'signal'], targetView: 'infrastruttura-rete', targetNameKey: 'spotlight.intent.network' },
        { keywords: ['stampant', 'drucker', 'zebra', 'barcode', 'etichett', 'label'], targetView: 'inventario-hardware', targetNameKey: 'spotlight.intent.inventory', subfilter: 'Stampante' },
        { keywords: ['scansion', 'nuovi', 'sconosciut', 'ip sconosciuto', 'lan scan', 'unbekannt'], targetView: 'scanner-lan', targetNameKey: 'spotlight.intent.lan_scanner' },
        { keywords: ['audit', 'sicurezza', 'nis2', 'hacker', 'honeypot', 'minacc', 'threat', 'sicherheit'], targetView: 'infrastruttura-rete', targetNameKey: 'spotlight.intent.security' }
    ];

    async function fetchDevicesCache() {
        try {
            const data = await Omnia.api.get('/api/it-assets/overview', { orNull: true });
            if (data) {
                const devs = (data.devices || []).map(d => ({
                    raw: d,
                    id: d.MAC_Address || d.Nome,
                    ip: d.IP_Address || '',
                    nome: d.Nome || t('spotlight.device.fallback'),
                    mac: d.MAC_Address || '',
                    tipo: d.Tipo_Dispositivo || 'Hardware',
                    reparto: d.Reparto || '',
                    ap: d.Nome_AP || d.Ultimo_MAC_AP || '',
                    stato: d.Stato_Connessione || 'Online',
                    title: `${d.Nome} (${d.IP_Address || 'N/A'})`,
                    desc: `IP: ${d.IP_Address || '-'} • MAC: ${d.MAC_Address || '-'} • ${t('spotlight.device.type')}: ${d.Tipo_Dispositivo || t('spotlight.device.fallback')} • ${d.Reparto || ''}`,
                    icon: (d.Tipo_Dispositivo && d.Tipo_Dispositivo.toLowerCase().includes('drucker')) ? '🖨️' : ((d.Tipo_Dispositivo && d.Tipo_Dispositivo.toLowerCase().includes('ap')) ? '📡' : '💻'),
                    category: t('spotlight.category.devices'),
                    action: () => Omnia.spotlight.showIpInfoModal(d)
                }));
                const aps = (data.access_points || []).map(a => ({
                    raw: a,
                    id: a.MAC_AP,
                    ip: a.IP_AP || a.IP_Address || '',
                    nome: a.Nome_Fisico || 'Access Point',
                    mac: a.MAC_AP || '',
                    tipo: 'Access Point',
                    reparto: a.Zona || '',
                    ap: a.Nome_Fisico || '',
                    stato: a.Stato || 'Online',
                    title: `${a.Nome_Fisico} (${a.IP_AP || a.MAC_AP})`,
                    desc: `MAC: ${a.MAC_AP} • ${t('spotlight.ap.zone')}: ${a.Zona || '-'} • ${t('spotlight.ap.status')}: ${a.Stato || t('spotlight.ap.active')}`,
                    icon: '📡',
                    category: t('spotlight.category.access_points'),
                    action: () => Omnia.spotlight.showIpInfoModal(a)
                }));
                cachedDevices = [...devs, ...aps];
            }
        } catch (e) {
            // Non-blocking fallback
        }
    }

    function createSpotlightDOM() {
        if (spotlightEl) return;

        const backdrop = document.createElement('div');
        backdrop.id = 'omnia-spotlight-backdrop';
        backdrop.className = 'omnia-spotlight-backdrop';
        backdrop.style.display = 'none';

        backdrop.innerHTML = `
            <div class="omnia-spotlight-modal" role="dialog" aria-modal="true" aria-label="Omnia Spotlight Command Palette">
                <div class="omnia-spotlight-header">
                    <span class="omnia-spotlight-icon">🔍</span>
                    <input type="text" id="omnia-spotlight-input" class="omnia-spotlight-input" 
                           placeholder="${escapeHTML(t('spotlight_search_placeholder'))}"
                           autocomplete="off" spellcheck="false" />
                </div>
                <div id="omnia-spotlight-body" class="omnia-spotlight-body"></div>
                <div class="omnia-spotlight-footer">
                    <div class="omnia-spotlight-keys">
                        <span><kbd>↑</kbd><kbd>↓</kbd> ${t('spotlight.footer.navigate')}</span>
                        <span><kbd>↵</kbd> ${t('spotlight.footer.select')}</span>
                        <span><kbd>ESC</kbd> ${t('close')}</span>
                    </div>
                    <div class="us-fw-600 us-c-fg-sky-600">Omnia Spotlight Enterprise</div>
                </div>
            </div>
        `;

        document.body.appendChild(backdrop);
        spotlightEl = backdrop;
        inputEl = document.getElementById('omnia-spotlight-input');
        resultsEl = document.getElementById('omnia-spotlight-body');

        backdrop.addEventListener('click', (e) => {
            if (e.target === backdrop) window.OmniaSpotlight.close();
        });

        inputEl.addEventListener('input', (e) => handleSearch(e.target.value));
        inputEl.addEventListener('keydown', handleKeydown);
    }

    function handleSearch(query) {
        const q = (query || '').trim().toLowerCase();
        selectedIndex = 0;
        const coreViews = getCoreViews();
        const quickActions = getQuickActions();

        if (!q) {
            // Default view: Core Views + Quick Actions
            currentResults = [
                ...coreViews.map(v => ({ ...v, action: () => { if (typeof loadView === 'function') loadView(v.id, v.title); } })),
                ...quickActions
            ];
            renderResults();
            return;
        }

        // 1. IP & Device Priority Match (Exact IP or Device Name match)
        const isIpPattern = /^(\d{1,3}\.){1,3}\d{0,3}$/.test(q);
        const matchedDevices = cachedDevices.filter(d => {
            const ipMatch = d.ip && d.ip.toLowerCase().includes(q);
            const nameMatch = d.nome && d.nome.toLowerCase().includes(q);
            const macMatch = d.mac && d.mac.toLowerCase().includes(q);
            return ipMatch || nameMatch || macMatch;
        }).slice(0, 8);

        // If user typed an IP address not in cache, offer on-the-fly general info / registration
        let onTheFlyIpResult = [];
        if (isIpPattern && q.split('.').length >= 3) {
            const exactExisting = cachedDevices.find(d => (d.ip || '').toLowerCase() === q);
            if (!exactExisting) {
                onTheFlyIpResult.push({
                    title: `⚡ ${t('spotlight.ip.title')} ${query}`,
                    desc: t('spotlight.ip.desc'),
                    icon: '🌐',
                    category: t('spotlight.category.ip_lookup'),
                    action: () => Omnia.spotlight.showIpInfoModal({ IP_Address: query, Nome: `Host-${query}` })
                });
            }
        }

        // 2. Semantic Intent check (In-Browser routing)
        let matchedSemantic = [];
        for (const rule of INTENT_RULES) {
            if (rule.keywords.some(k => q.includes(k))) {
                if (rule.customAction) {
                    matchedSemantic.push({
                        title: `⚡ ${t('spotlight.intent.open')} ${t('spotlight.action.security.title')}`,
                        desc: `${t('spotlight.intent.suggestion_for')} "${query}"`,
                        icon: '🛡️',
                        category: t('spotlight.category.smart_routing'),
                        action: rule.customAction
                    });
                } else {
                    // Rules with a fixed name (Server) carry targetName, the others a locale key
                    const targetName = rule.targetName || t(rule.targetNameKey);
                    matchedSemantic.push({
                        title: `⚡ ${t('spotlight.intent.go_to')} ${targetName}`,
                        desc: `${t('spotlight.intent.suggestion_for')} "${query}"`,
                        icon: '💡',
                        category: t('spotlight.category.smart_routing'),
                        action: () => { if (typeof loadView === 'function') loadView(rule.targetView, targetName); }
                    });
                }
                break;
            }
        }

        // 3. Views filter
        const matchedViews = coreViews.filter(v => 
            v.title.toLowerCase().includes(q) || v.desc.toLowerCase().includes(q)
        ).map(v => ({ ...v, action: () => { if (typeof loadView === 'function') loadView(v.id, v.title); } }));

        // 4. Quick Actions filter
        const matchedActions = quickActions.filter(a => 
            a.title.toLowerCase().includes(q) || a.desc.toLowerCase().includes(q)
        );

        // Devices and IP results get highest priority when searching
        currentResults = [...matchedDevices, ...onTheFlyIpResult, ...matchedSemantic, ...matchedViews, ...matchedActions];
        renderResults();
    }

    function renderResults() {
        if (!resultsEl) return;
        if (currentResults.length === 0) {
            resultsEl.innerHTML = `
                <div class="us-ta-center us-p-32px-16px us-c-fg-slate-500">
                    <div class="us-fs-1_8rem us-mb-6px">🔍</div>
                    <div class="us-fw-600 us-c-fg-slate-900">${t('spotlight.empty.title')}</div>
                    <div class="us-fs-0_8rem us-mt-4px">${t('spotlight.empty.hint')}</div>
                </div>
            `;
            return;
        }

        let html = '';
        let lastCategory = '';

        currentResults.forEach((item, idx) => {
            if (item.category !== lastCategory) {
                lastCategory = item.category;
                html += `<div class="omnia-spotlight-group-title">${escapeHTML(lastCategory)}</div>`;
            }
            const isActive = idx === selectedIndex ? ' active' : '';
            html += `
                <div class="omnia-spotlight-item${isActive}" data-index="${idx}" data-on-click="OmniaSpotlight.selectIndex" data-args="${escapeHTML(JSON.stringify([idx]))}">
                    <div class="omnia-spotlight-item-left">
                        <div class="omnia-spotlight-item-icon">${item.icon || '📌'}</div>
                        <div class="omnia-spotlight-item-content">
                            <span class="omnia-spotlight-item-title">${escapeHTML(item.title)}</span>
                            <span class="omnia-spotlight-item-desc">${escapeHTML(item.desc || '')}</span>
                        </div>
                    </div>
                    <span class="omnia-spotlight-badge">${escapeHTML(item.category)}</span>
                </div>
            `;
        });

        resultsEl.innerHTML = html;
        scrollActiveIntoView();
    }

    function scrollActiveIntoView() {
        const activeNode = resultsEl.querySelector('.omnia-spotlight-item.active');
        if (activeNode) {
            activeNode.scrollIntoView({ block: 'nearest' });
        }
    }

    function handleKeydown(e) {
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            if (currentResults.length > 0) {
                selectedIndex = (selectedIndex + 1) % currentResults.length;
                updateActiveSelection();
            }
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            if (currentResults.length > 0) {
                selectedIndex = (selectedIndex - 1 + currentResults.length) % currentResults.length;
                updateActiveSelection();
            }
        } else if (e.key === 'Enter') {
            e.preventDefault();
            if (currentResults[selectedIndex]) {
                window.OmniaSpotlight.selectIndex(selectedIndex);
            }
        } else if (e.key === 'Escape') {
            e.preventDefault();
            window.OmniaSpotlight.close();
        }
    }

    function updateActiveSelection() {
        const items = resultsEl.querySelectorAll('.omnia-spotlight-item');
        items.forEach((item, idx) => {
            item.classList.toggle('active', idx === selectedIndex);
        });
        scrollActiveIntoView();
    }

    // Global Public Interface
    window.OmniaSpotlight = {
        open: function() {
            createSpotlightDOM();
            fetchDevicesCache();
            spotlightEl.style.display = 'flex';
            if (inputEl) {
                inputEl.value = '';
                inputEl.focus();
            }
            handleSearch('');
        },
        close: function() {
            if (spotlightEl) spotlightEl.style.display = 'none';
        },
        selectIndex: function(idx) {
            const item = currentResults[idx];
            if (item && typeof item.action === 'function') {
                item.action();
            }
        }
    };

    // Global Key Listener: Ctrl+K or Cmd+K
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
            e.preventDefault();
            if (spotlightEl && spotlightEl.style.display === 'flex') {
                window.OmniaSpotlight.close();
            } else {
                window.OmniaSpotlight.open();
            }
        }
    });

    // Shared with js/components/spotlight_ip_info.js (cachedDevices is reassigned, so it is read through a getter)
    Omnia.spotlight.getCachedDevices = () => cachedDevices;

})();
