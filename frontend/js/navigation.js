// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Navigation & Menu Orchestrator
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
// Compliant with WCAG 2.2 AA Accessibility & Smooth Micro-Transitions
Omnia.access = Omnia.access || {};
Omnia.nav = Omnia.nav || {};

// Icon helper using monochromatic SVG OmniaIcons with emoji fallback
function getNavIcon(nameOrEmoji, size = 18) {
    if (Omnia.icons && typeof Omnia.icons.get === 'function') {
        const iconMap = {
            '📈': 'reports', '🚜': 'forklift', 'forklift': 'forklift', 'fleet': 'forklift',
            '🔧': 'wrench', '🛠️': 'tools', '⚠️': 'alert', '📝': 'file-text',
            '📡': 'radio', 'radio': 'radio', 'network': 'network', 'clipboard': 'clipboard',
            '🏭': 'factory', 'factory': 'factory', 'building': 'building', 'package': 'package',
            '👔': 'users', 'users': 'users', 'user': 'user', '📅': 'calendar',
            'calendar': 'calendar', '🕒': 'clock', 'clock': 'clock', '⭐': 'award',
            'award': 'award', '🎓': 'book', '📖': 'book', 'book': 'book',
            '📒': 'file-text', 'file-text': 'file-text', '📇': 'phone', 'phone': 'phone',
            '⚙️': 'settings', 'settings': 'settings', 'home': 'home', 'link': 'link',
            'layers': 'layers', 'search': 'search', 'zap': 'zap'
        };
        const key = iconMap[nameOrEmoji] || nameOrEmoji;
        if (key && typeof key === 'string' && !key.match(/\p{Emoji}/u)) {
            return Omnia.icons.get(key, size, 1.5);
        }
    }
    return `<span aria-hidden="true">${nameOrEmoji}</span>`;
}

// Toggle between Compact Icon Rail (64px) and Expanded Sidebar (228px)
Omnia.nav.toggleSidebarCompact = function() {
    const sidebar = document.querySelector('.sidebar');
    if (!sidebar) return;
    const isNowCompact = !sidebar.classList.contains('sidebar-compact');
    if (isNowCompact) {
        sidebar.classList.add('sidebar-compact');
        localStorage.setItem('omnia_sidebar_compact', 'true');
    } else {
        sidebar.classList.remove('sidebar-compact');
        localStorage.setItem('omnia_sidebar_compact', 'false');
    }
    Omnia.nav.updateSidebarToggleUI();
};

Omnia.nav.updateSidebarToggleUI = function() {
    const toggleBtn = document.getElementById('sidebar-collapse-toggle-btn');
    const sidebar = document.querySelector('.sidebar');
    if (!toggleBtn || !sidebar) return;
    const isCompact = sidebar.classList.contains('sidebar-compact');
    const expandText = t('nav_expand') || 'Expand sidebar';
    const collapseText = t('nav_collapse') || 'Collapse sidebar';
    toggleBtn.setAttribute('data-tooltip', isCompact ? expandText : collapseText);
    toggleBtn.setAttribute('aria-label', isCompact ? expandText : collapseText);
    toggleBtn.innerHTML = isCompact 
        ? `<span class="toggle-icon" aria-hidden="true">▶</span>` 
        : `<span class="toggle-icon" aria-hidden="true">◀</span> <span class="toggle-label">${collapseText}</span>`;
};

// Setup floating flyouts for compact rail mode
function setupSidebarFlyouts() {
    const sidebar = document.querySelector('.sidebar');
    const cards = document.querySelectorAll('.sidebar .nav-group-card');
    cards.forEach(card => {
        const drawer = card.querySelector('.nav-drawer');
        if (!drawer) return;

        let closeTimer = null;

        const showFlyout = () => {
            if (!sidebar || !sidebar.classList.contains('sidebar-compact')) return;
            if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
            const rect = card.getBoundingClientRect();
            drawer.style.position = 'fixed';
            drawer.style.left = (rect.right + 8) + 'px';
            drawer.style.top = Math.max(12, Math.min(rect.top, window.innerHeight - 380)) + 'px';
            drawer.style.display = 'flex';
            drawer.style.zIndex = '99999';
        };

        const hideFlyout = () => {
            if (!sidebar || !sidebar.classList.contains('sidebar-compact')) return;
            closeTimer = setTimeout(() => {
                drawer.style.display = '';
                drawer.style.position = '';
                drawer.style.left = '';
                drawer.style.top = '';
                drawer.style.zIndex = '';
            }, 150);
        };

        card.addEventListener('mouseenter', showFlyout);
        card.addEventListener('mouseleave', hideFlyout);
        drawer.addEventListener('mouseenter', () => {
            if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
        });
        drawer.addEventListener('mouseleave', hideFlyout);
    });
}

// The entries of the left menu, in order. Their keys are listed again in
// backend/src/user_menu.rs (MENU_KEYS, kept equal by a test) for "My menu".
Omnia.nav.menuItems = function() {
    return [
        { 
            key: 'monitor-struttura', 
            icon: 'floor-plan', 
            label: tOpt('nav_area_monitor_struttura') || t('nav.menu.structure_monitor'), 
            action: 'monitor-struttura', 
            title: tOpt('nav_area_monitor_struttura_title') || t('nav.menu.structure_monitor_alt'), 
            visible: true 
        },
        {
            key: 'registro-disconnessioni',
            icon: 'plug-off',
            label: t('nav.menu.disconnection_log'),
            action: 'registro-disconnessioni',
            title: t('nav.menu.disconnection_log_alt'),
            visible: true
        },
        { 
            key: 'scanner-lan', 
            icon: 'radar-sweep', 
            label: tOpt('nav_area_scanner_lan') || t('nav.menu.lan_scanner'), 
            action: 'scanner-lan', 
            title: tOpt('nav_area_scanner_lan_title') || t('nav.menu.lan_scanner_alt'), 
            visible: true 
        },
        { 
            key: 'infrastruttura-rete', 
            icon: 'network-tree', 
            label: tOpt('nav_area_infrastruttura_rete') || t('nav.menu.network_infrastructure'), 
            action: 'infrastruttura-rete', 
            title: tOpt('nav_area_infrastruttura_rete_title') || t('nav.menu.network_infrastructure_alt'), 
            visible: true 
        },
        { 
            key: 'inventario-hardware', 
            icon: 'hardware-list', 
            label: tOpt('nav_area_inventario_hardware') || t('nav.menu.hardware_inventory'), 
            action: 'inventario-hardware', 
            title: tOpt('nav_area_inventario_hardware_title') || t('nav.menu.hardware_inventory_alt'),
            visible: true,
            // maintenance is one of its tabs (session 20x C)
            alsoActive: ['manutenzione', 'maintenance', 'valutazioni', 'manutenzione-operativa']
        },
        {
            key: 'it-assets-hub',
            icon: 'stethoscope',
            label: t('nav.menu.it_assets'),
            action: 'it-assets-monitor',
            title: t('nav.menu.it_assets_alt'),
            // the router opens the it-assets-* views to the Admin level (Administrator, IT Manager)
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        {
            key: 'cloud',
            icon: 'cloud-account',
            label: t('cloud.nav'),
            action: 'cloud',
            title: t('cloud.title'),
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        { 
            key: 'directory-scan', 
            icon: 'file-scan', 
            label: 'Omnia Scan', 
            action: 'directory-scan', 
            title: t('nav.menu.omnia_scan_security_malware'), 
            // every scan is Admin on the server (access_control.rs)
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        { 
            key: 'manutenzione', 
            icon: 'service-wrench', 
            label: tOpt('nav_area_manutenzione') || t('nav.menu.maintenance'), 
            action: 'manutenzione', 
            title: tOpt('nav_area_manutenzione_title') || t('nav.menu.maintenance_alt'),
            // a tab of the hardware inventory now; its own entry only for a user given the
            // maintenance area without the inventory one, who would otherwise lose it
            visible: !!(Omnia.access && typeof Omnia.access.canOpenView === 'function') && !Omnia.access.canOpenView('inventario-hardware')
        },
        { 
            key: 'calendario', 
            icon: 'calendar-plan', 
            label: tOpt('nav_area_calendario') || t('nav.menu.calendar_scheduling'), 
            action: 'calendario', 
            title: tOpt('nav_area_calendario_title') || t('nav.menu.calendar_scheduling'), 
            visible: true 
        },
        { 
            key: 'server', 
            icon: 'server-rack', 
            label: tOpt('nav_area_server') || 'Server', 
            action: 'server', 
            title: tOpt('nav_area_server_title') || t('nav.menu.server_monitoring_supervision'), 
            visible: true 
        },
        {
            key: 'snmp',
            icon: 'snmp-device',
            label: t('snmp.nav'),
            action: 'snmp',
            title: t('snmp.title'),
            visible: true
        },
        {
            key: 'configurazioni-rete',
            icon: 'config-file',
            label: t('netconfig.nav'),
            action: 'configurazioni-rete',
            title: t('netconfig.title'),
            // read-only copies of device configurations: Administrator and IT Manager only
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        {
            key: 'traffico',
            icon: 'traffic-flow',
            label: t('flows.nav'),
            action: 'traffico',
            title: t('flows.title'),
            visible: true
        },
        {
            key: 'macchinari-ot',
            icon: 'factory-ot',
            label: t('ot.nav'),
            action: 'macchinari-ot',
            title: t('ot.title'),
            visible: true
        },
        {
            // the smart devices (IoT) next to the industrial machines (OT), so neither is looked for in the other
            key: 'dispositivi-smart',
            icon: 'chip-iot',
            label: t('iot.title'),
            action: 'dispositivi-smart',
            title: t('iot.title'),
            visible: true
        },
        {
            key: 'registro-azioni',
            icon: 'list-clock',
            label: t('action_log.nav'),
            action: 'registro-azioni',
            title: t('action_log.title'),
            visible: true
        },
        {
            key: 'riepiloghi',
            icon: 'report-stack',
            label: t('digests.nav'),
            action: 'riepiloghi',
            title: t('digests.title'),
            visible: true
        },
        {
            key: 'metriche',
            icon: 'chart-line',
            label: t('metrics.nav'),
            action: 'metriche',
            title: t('metrics.title'),
            visible: true
        },
        {
            key: 'dispositivi-non-autorizzati',
            icon: 'device-ban',
            label: t('rogue.nav'),
            action: 'dispositivi-non-autorizzati',
            title: t('rogue.title'),
            visible: true
        },
        {
            key: 'registro-log',
            icon: 'file-hash',
            label: t('logs.nav'),
            action: 'registro-log',
            title: t('logs.title'),
            visible: true
        },
        {
            key: 'vulnerabilita',
            icon: 'bug',
            label: t('vuln.nav'),
            action: 'vulnerabilita',
            title: t('vuln.title'),
            // the vulnerabilities of each device: Administrator and IT Manager only (need to know)
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        {
            key: 'centro-minacce',
            icon: 'threat-alert',
            label: t('threatnews.nav'),
            action: 'centro-minacce',
            title: t('threatnews.title'),
            visible: true
        },
        {
            key: 'omnia-shield',
            icon: 'shield-clock',
            label: t('shield.nav'),
            action: 'omnia-shield',
            title: t('shield.title'),
            visible: true
        },
        {
            key: 'conformita',
            icon: 'clipboard-check',
            label: t('compliance.nav'),
            action: 'conformita',
            title: t('compliance.title'),
            visible: true
        },
        {
            key: 'endpoint',
            icon: 'laptop-shield',
            label: t('endpoint.nav'),
            action: 'endpoint',
            title: t('endpoint.title'),
            // every part of the page is Admin only (views/endpoint_view.js)
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        {
            key: 'agent-shield',
            icon: 'bot-shield',
            label: t('agent_shield.nav'),
            action: 'agent-shield',
            title: t('agent_shield.title'),
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        },
        {
            key: 'incidenti-nis2',
            icon: 'siren',
            label: t('nis2.nav'),
            action: 'incidenti-nis2',
            title: t('nis2.title'),
            visible: typeof window.canDo === 'function' && window.canDo('admin')
        }
    ];
};

// Render whole sidebar according to technical schema with WCAG 2.2 AA accessibility
function renderSidebar() {
    const nav = document.getElementById('sidebar-nav');
    if (!nav) return;

    const activeView = window.currentActiveView || 'monitor-struttura';
    const menuItems = Omnia.nav.menuItems();

    let html = '';
    menuItems.forEach(item => {
        // views outside the user's areas are not offered (the server would refuse their data)
        if (!item.visible || (typeof Omnia.access.canOpenView === 'function' && !Omnia.access.canOpenView(item.action))) return;
        // "My menu" only hides entries; a hidden view still opens from a link
        if (typeof Omnia.nav.isMenuHidden === 'function' && Omnia.nav.isMenuHidden(item.key)) return;
        const isActive = activeView === item.key || activeView === item.action || (item.alsoActive || []).includes(activeView);
        const hasIcon = !!item.icon;
        const iconHtml = hasIcon ? `<span class="nav-icon" aria-hidden="true">${getNavIcon(item.icon, 20)}</span>` : '';
        html += `
            <li role="none">
                <a href="#" class="nav-link-btn ${isActive ? 'active' : ''} us-transition-background-0_2s-ease-border-color-0_2s-ease-co" 
                   role="menuitem"
                   aria-current="${isActive ? 'page' : 'false'}"
                   data-view="${item.action}" 
                   data-title="${item.title}" 
                   data-clean-title="${item.label}"
                   id="nav-btn-${item.key.replace(/[^a-zA-Z0-9]/g, '-')}"
                  >
                    ${iconHtml}
                    <span class="nav-link-text">${item.label}</span>
                </a>
            </li>
        `;
    });

    nav.innerHTML = html;
    nav.setAttribute('role', 'menu');
    nav.setAttribute('aria-label', t('nav.main_navigation'));
    Omnia.nav.showServerVersion();

    const settingsBtn = document.getElementById('nav-btn-settings');
    if (settingsBtn && typeof Omnia.access.canOpenView === 'function') settingsBtn.hidden = !Omnia.access.canOpenView('settings');
    if (settingsBtn) {
        settingsBtn.classList.toggle('active', activeView === 'settings');
        const spanText = settingsBtn.querySelector('.nav-link-text');
        if (spanText) spanText.textContent = tOpt('nav_area_configurazione') || 'Konfiguration';
        settingsBtn.setAttribute('data-clean-title', tOpt('nav_area_configurazione') || 'Konfiguration');
        const iconSpan = settingsBtn.querySelector('.nav-icon');
        if (iconSpan) iconSpan.innerHTML = getNavIcon('cog', 20);
    }

    nav.querySelectorAll('a[data-view]').forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const view = link.getAttribute('data-view');
            const title = link.getAttribute('data-title');
            if (typeof loadView === 'function') loadView(view, title);
        });
        link.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                link.click();
            }
        });
    });

    setupSidebarFlyouts();
    setupPillDockTooltips();
    if (typeof Omnia.nav.updateSidebarToggleUI === 'function') Omnia.nav.updateSidebarToggleUI();
    if (typeof Omnia.nav.applySidebarPillDockMode === 'function') Omnia.nav.applySidebarPillDockMode();
    if (typeof window.renderTopbarIconNav === 'function') window.renderTopbarIconNav();
    if (typeof window.updateTopbarUserInfo === 'function') window.updateTopbarUserInfo();
}

window.renderSidebar = renderSidebar;

// The sidebar shows the version of the running server (GET /api/system/version), asked once per page.
Omnia.nav.showServerVersion = (function() {
    let asked = false;
    return function() {
        const el = document.getElementById('sidebar-version-number');
        if (asked || !el) return;
        asked = true;
        Omnia.api.get('/api/system/version', { orNull: true }).then(data => {
            if (data && typeof data.version === 'string') el.textContent = data.version;
            else asked = false;
        }).catch(() => { asked = false; });
    };
})();

function setupPillDockTooltips() {
    let tooltipEl = document.getElementById('omnia-pill-dock-tooltip');
    if (!tooltipEl) {
        tooltipEl = document.createElement('div');
        tooltipEl.id = 'omnia-pill-dock-tooltip';
        tooltipEl.className = 'omnia-floating-pill-tooltip';
        document.body.appendChild(tooltipEl);
    }

    const buttons = document.querySelectorAll('.sidebar .nav-link-btn, .sidebar #sidebar-logo-picture, .sidebar .sidebar-dock-toggle-btn');
    buttons.forEach(btn => {
        if (btn.dataset.pillTooltipBound) return;
        btn.dataset.pillTooltipBound = 'true';
        btn.addEventListener('mouseenter', () => {
            const sidebar = document.getElementById('main-sidebar');
            if (!sidebar || !sidebar.classList.contains('omnia-pill-dock')) return;

            let title = btn.getAttribute('data-clean-title') || btn.getAttribute('data-title') || btn.getAttribute('title') || '';
            const currentLangCode = (window.currentLang || document.documentElement.lang || 'de').toLowerCase();
            if (btn.id === 'sidebar-logo-picture') {
                title = t('nav.menu.omnia_network_home');
            }
            if (btn.id === 'sidebar-dock-mode-toggle') {
                const isPill = sidebar.classList.contains('omnia-pill-dock');
                if (isPill) {
                    title = t('nav.menu.switch_expanded_sidebar');
                } else {
                    title = t('nav.menu.switch_floating_pill_dock');
                }
            }
            if (!title) return;

            const cleanText = title.replace(/^[\p{Emoji}\s•>]+/u, '').trim() || title;

            const rect = btn.getBoundingClientRect();
            tooltipEl.innerHTML = `<span class="pill-tooltip-dot"></span><span class="pill-tooltip-text">${escapeHTML(cleanText)}</span>`;
            tooltipEl.style.left = (rect.right + 12) + 'px';
            tooltipEl.style.top = (rect.top + rect.height / 2) + 'px';
            tooltipEl.classList.add('visible');
        });

        btn.addEventListener('mouseleave', () => {
            tooltipEl.classList.remove('visible');
        });

        btn.addEventListener('click', () => {
            tooltipEl.classList.remove('visible');
        });
    });
}
