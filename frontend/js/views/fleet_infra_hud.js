// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - HUD of the 3D infrastructure view: toolbar, node style, legend and context menu
// Every button does what it says: the context menu opens the device panel, the real isolation
// route or the real port check (fleet_infra_drawer.js); nothing only shows a success message.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    // One document click listener for every render: closes the context menu
    let dismissBound = false;

    function styleOptions(current) {
        const nodes3d = Omnia.fleet.infraNodes3d;
        return [
            [nodes3d.STYLE_DEVICES, 'infra.hud.style_devices'],
            [nodes3d.STYLE_SYMBOLS, 'infra.hud.style_symbols'],
            [nodes3d.STYLE_SHAPES, 'infra.hud.style_shapes']
        ].map(([value, key]) => `<option value="${value}" ${value === current ? 'selected' : ''}>${escapeHTML(t(key))}</option>`).join('');
    }

    function legendHtml() {
        return [['normal', 'infra.legend.normal'], ['warning', 'infra.legend.warning'], ['critical', 'infra.legend.critical']]
            .map(([status, key]) => `
                <div class="infra-legend-item">
                    <span class="infra-legend-dot infra-dot-${escapeHTML(status)}"></span>
                    <span>${escapeHTML(t(key))}</span>
                </div>`).join('');
    }

    // Context menu entries; the port check and the isolation are Admin routes
    function contextItemsHtml(isAdmin) {
        const items = [['details', 'ℹ️', 'infra.context.details', '']];
        if (isAdmin) {
            items.push(['scan', '🔍', 'infra.context.scan_ports', '']);
            items.push(['isolate', '🛡️', 'infra.context.isolate', 'danger']);
        }
        return items.map(([action, icon, key, extraClass]) => `
                <button type="button" class="infra-context-item ${escapeHTML(extraClass)}" data-on-click="OmniaInfraHud.execContextAction" data-args="${escapeHTML(JSON.stringify([action]))}">
                    <span>${escapeHTML(icon)}</span> ${escapeHTML(t(key))}
                </button>`).join('');
    }

    function renderInfraHudOverlay(container, engine) {
        if (!container) return;
        const nodes3d = Omnia.fleet.infraNodes3d;
        const current = engine ? engine.style : nodes3d.styleStore.get();
        const isAdmin = typeof window.canDo === 'function' && window.canDo('admin');

        const overlay = document.createElement('div');
        overlay.className = 'infra-hud-overlay';
        overlay.id = 'infra-hud-overlay';

        overlay.innerHTML = `
            <div class="infra-hud-toolbar-top">
                <button type="button" class="infra-hud-btn" id="hud-freeze-btn" data-on-click="OmniaInfraHud.toggleFreeze">
                    ${escapeHTML(t('infra.hud.freeze'))}
                </button>
                <button type="button" class="infra-hud-btn" id="hud-dag-btn" data-on-click="OmniaInfraHud.toggleDagMode">
                    ${escapeHTML(t('infra.hud.dag'))}
                </button>
                <button type="button" class="infra-hud-btn" data-on-click="OmniaInfraHud.resetCamera">
                    ${escapeHTML(t('infra.hud.center_camera'))}
                </button>
                <label class="infra-hud-style">
                    <span>${escapeHTML(t('infra.hud.style_label'))}</span>
                    <select id="hud-style-select" data-on-change="OmniaInfraHud.setStyle" data-args='["$value"]'>
                        ${styleOptions(current)}
                    </select>
                </label>
                <button type="button" class="infra-hud-btn" data-on-click="OmniaInfraHud.resetLayout" title="${escapeHTML(t('infra.hud.reset_layout_tip'))}">
                    ${escapeHTML(t('infra.hud.reset_layout'))}
                </button>
            </div>

            <div class="infra-hud-legend">
                ${legendHtml()}
                <div class="infra-legend-hint">${escapeHTML(t('infra.hud.mouse_hint'))}</div>
                <div class="infra-legend-hint" id="hud-style-fallback" hidden>${escapeHTML(t('infra.hud.style_fallback', { count: nodes3d.MAX_DETAILED_NODES }))}</div>
            </div>

            <div class="infra-context-menu" id="infra-context-menu">
                <div class="infra-context-header" id="infra-context-header"></div>
                ${contextItemsHtml(isAdmin)}
            </div>
        `;

        container.appendChild(overlay);
        Hud.updateStyleFallback();

        if (!dismissBound) {
            dismissBound = true;
            document.addEventListener('click', () => {
                const menu = document.getElementById('infra-context-menu');
                if (menu) menu.classList.remove('open');
            });
        }
    }

    const Hud = {
        activeNode: null,
        engineRef: null,
        renderOverlay: renderInfraHudOverlay,

        attach(engine) {
            this.engineRef = engine;
        },

        showContextMenu(node, event) {
            this.activeNode = node;
            const menu = document.getElementById('infra-context-menu');
            const header = document.getElementById('infra-context-header');
            if (!menu) return;

            if (header) {
                header.textContent = `${node.hostname} (${node.ip})`;
            }

            const x = (event && (event.clientX || event.pageX)) || 120;
            const y = (event && (event.clientY || event.pageY)) || 120;
            menu.style.left = `${Math.min(window.innerWidth - 240, x)}px`;
            menu.style.top = `${Math.min(window.innerHeight - 160, y)}px`;
            menu.classList.add('open');
        },

        execContextAction(action) {
            const node = this.activeNode;
            if (!node) return;

            const menu = document.getElementById('infra-context-menu');
            if (menu) menu.classList.remove('open');

            const drawer = window.OmniaInfraDrawer;
            if (!drawer) return;
            if (action === 'details') drawer.openDrawer(node);
            else if (action === 'scan') drawer.scanPorts(node);
            else if (action === 'isolate') drawer.isolate(node);
        },

        toggleFreeze() {
            if (!this.engineRef) return;
            const frozen = this.engineRef.toggleFreeze();
            const btn = document.getElementById('hud-freeze-btn');
            if (btn) {
                btn.classList.toggle('active', frozen);
                btn.textContent = frozen ? t('infra.hud.resume') : t('infra.hud.freeze');
            }
        },

        toggleDagMode() {
            if (!this.engineRef) return;
            const dag = this.engineRef.toggleDagMode();
            const btn = document.getElementById('hud-dag-btn');
            if (btn) btn.classList.toggle('active', dag);
        },

        setStyle(value) {
            if (!this.engineRef) return;
            this.engineRef.setStyle(value);
            this.updateStyleFallback();
        },

        // Above MAX_DETAILED_NODES nodes the chosen style is replaced by simple shapes: say so
        updateStyleFallback() {
            const note = document.getElementById('hud-style-fallback');
            if (!note) return;
            const nodes3d = Omnia.fleet.infraNodes3d;
            const count = this.engineRef ? this.engineRef.nodes.length : 0;
            const style = this.engineRef ? this.engineRef.style : nodes3d.styleStore.get();
            note.hidden = nodes3d.effectiveStyle(style, count) === style;
        },

        resetLayout() {
            if (!this.engineRef) return;
            this.engineRef.resetLayout();
            if (typeof window.showToast === 'function') window.showToast(t('infra.hud.reset_layout_done'), 'info');
        },

        resetCamera() {
            if (this.engineRef && typeof this.engineRef.centerGraph === 'function') {
                this.engineRef.centerGraph(800);
            }
        }
    };

    window.OmniaInfraHud = Hud;
})(window);
