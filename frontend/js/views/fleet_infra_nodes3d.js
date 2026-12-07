// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - 3D device models of the network infrastructure graph
// Three styles: 1 real devices (Wi-Fi router, open laptop, switch with RJ45 ports, desktop PC),
// 2 classic network symbols, 3 simple shapes. The model follows the node's `type` from Omnia
// (fleet_infra_data.js), never its name or address. Geometries and materials are shared: one set
// per part and status colour, disposed with the factory. Mouse controls: dragging pins a node,
// the wheel over a node scales it, Shift+wheel stretches its height, Alt+wheel its width.
// Pinned positions and scales are kept per node id in localStorage (capped).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
(function(window) {
    'use strict';

    const STYLE_DEVICES = 1;
    const STYLE_SYMBOLS = 2;
    const STYLE_SHAPES = 3;
    const STYLES = [STYLE_DEVICES, STYLE_SYMBOLS, STYLE_SHAPES];
    // Above this many nodes every node is drawn as a simple shape
    const MAX_DETAILED_NODES = 150;
    const STYLE_KEY = 'omnia_infra3d_style';
    const LAYOUT_KEY = 'omnia_infra3d_layout';
    const MAX_LAYOUT_ENTRIES = 500;
    const SCALE_MIN = 0.4;
    const SCALE_MAX = 4.0;
    const SCALE_STEP = 0.15;
    // Half the height of the tallest model: the label sits below it
    const LABEL_OFFSET = 11;
    // No prediction colour: Omnia has no model that predicts anything
    const STATUS_COLORS = { critical: '#ff0044', warning: '#ffaa00', normal: '#00f5ff' };

    const LAPTOP_TYPE = /laptop|notebook|portatile|ordinateur portable|port[aá]til/i;

    // node.type -> the model drawn
    function modelOf(node) {
        switch (node && node.type) {
            case 'firewall':
            case 'ap':
                return 'router';
            case 'server':
                return 'server';
            case 'switch':
                return 'switch';
            default:
                // a computer recorded as a laptop (inventory type, any of the five languages) is drawn open
                return LAPTOP_TYPE.test(String((node && node.typeLabel) || '')) ? 'laptop' : 'desktop';
        }
    }

    function statusOf(node) {
        if (node && (node.status === 'critical' || node.isRogue)) return 'critical';
        if (node && node.status === 'warning') return 'warning';
        return 'normal';
    }

    function validStyle(style) {
        const s = Number(style);
        return STYLES.includes(s) ? s : STYLE_DEVICES;
    }

    // The style really drawn: large networks always get simple shapes
    function effectiveStyle(style, nodeCount) {
        return nodeCount > MAX_DETAILED_NODES ? STYLE_SHAPES : validStyle(style);
    }

    function clampScale(value) {
        const v = Number(value);
        if (!isFinite(v)) return 1;
        return Math.max(SCALE_MIN, Math.min(SCALE_MAX, v));
    }

    function labelY(scaleY) {
        return -(LABEL_OFFSET * clampScale(scaleY)) - 2;
    }

    // --- shared geometries and materials -------------------------------------------------------

    function createFactory(THREE) {
        const geometries = new Map();
        const materials = new Map();

        function shared(cache, key, make) {
            if (!cache.has(key)) cache.set(key, make());
            return cache.get(key);
        }
        const box = (w, h, d) => shared(geometries, `box:${w}:${h}:${d}`, () => new THREE.BoxGeometry(w, h, d));
        const cylinder = (top, bottom, h, seg) => shared(geometries, `cyl:${top}:${bottom}:${h}:${seg}`, () => new THREE.CylinderGeometry(top, bottom, h, seg));
        const sphere = (r, seg) => shared(geometries, `sph:${r}:${seg}`, () => new THREE.SphereGeometry(r, seg, seg));
        const plane = (w, h) => shared(geometries, `plane:${w}:${h}`, () => new THREE.PlaneGeometry(w, h));
        const octahedron = (r) => shared(geometries, `oct:${r}`, () => new THREE.OctahedronGeometry(r, 0));

        function palette(status) {
            const hex = STATUS_COLORS[status] || STATUS_COLORS.normal;
            return {
                dark: shared(materials, 'dark', () => new THREE.MeshStandardMaterial({ color: 0x1e293b, metalness: 0.4, roughness: 0.35 })),
                silver: shared(materials, 'silver', () => new THREE.MeshStandardMaterial({ color: 0x475569, metalness: 0.5, roughness: 0.3 })),
                accent: shared(materials, `accent:${status}`, () => {
                    const color = new THREE.Color(hex);
                    return new THREE.MeshStandardMaterial({ color: color, emissive: color, emissiveIntensity: 0.45, metalness: 0.2, roughness: 0.25 });
                }),
                led: shared(materials, `led:${status}`, () => new THREE.MeshBasicMaterial({ color: new THREE.Color(hex) })),
                screen: shared(materials, 'screen', () => new THREE.MeshBasicMaterial({ color: 0x07101e })),
                trackPoint: shared(materials, 'trackpoint', () => new THREE.MeshBasicMaterial({ color: 0xff0044 })),
                white: shared(materials, 'white', () => new THREE.MeshBasicMaterial({ color: 0xffffff }))
            };
        }

        function part(parent, geometry, material, x, y, z) {
            const mesh = new THREE.Mesh(geometry, material);
            mesh.position.set(x || 0, y || 0, z || 0);
            parent.add(mesh);
            return mesh;
        }

        // Style 1: real devices
        const DEVICES = {
            router(g, m) {
                part(g, box(14, 3.4, 9.5), m.dark, 0, -1, 0);
                part(g, box(13, 0.7, 8.5), m.accent, 0, 1.0, 0);
                part(g, box(10.5, 0.8, 0.5), m.led, 0, -1, 4.8);
                [-5, 0, 5].forEach(ax => {
                    part(g, cylinder(0.35, 0.5, 9.5, 12), m.silver, ax, 4.2, -3.6);
                    part(g, sphere(0.65, 12), m.led, ax, 9.0, -3.6);
                });
            },
            server(g, m) {
                // an open laptop
                part(g, box(13, 1.1, 9), m.dark, 0, -3.5, 1.5);
                part(g, sphere(0.45, 10), m.trackPoint, 0, -2.8, 1.2);
                const lid = new THREE.Group();
                lid.position.set(0, -3.2, -2.8);
                lid.rotation.x = -0.22;
                part(lid, box(13, 8.8, 0.8), m.accent, 0, 4.4, 0);
                part(lid, plane(11.6, 7.4), m.screen, 0, 4.4, 0.45);
                g.add(lid);
            },
            switch(g, m) {
                part(g, box(14.5, 4.4, 8.5), m.dark, 0, 0, 0);
                part(g, box(13.8, 0.6, 7.8), m.accent, 0, 2.4, 0);
                for (let i = -3; i <= 3; i++) part(g, box(1.3, 1.4, 0.4), m.led, i * 1.8, 0, 4.3);
            },
            laptop(g, m) {
                DEVICES.server(g, m);
            },
            desktop(g, m) {
                // monitor and case
                part(g, box(10.5, 7.2, 1.0), m.accent, -1.5, 1.8, 0);
                part(g, plane(9.2, 5.8), m.screen, -1.5, 1.8, 0.55);
                part(g, box(1.4, 3.2, 1.0), m.silver, -1.5, -2.5, -0.2);
                part(g, box(5.5, 0.6, 4.0), m.dark, -1.5, -4.0, 0.5);
                part(g, box(3.6, 8.2, 6.5), m.dark, 5.8, 0, 0);
                part(g, sphere(0.55, 12), m.led, 5.8, 2.2, 3.3);
            }
        };

        // Style 2: classic network symbols (router puck, server tower, round node)
        function symbol(model, g, m) {
            if (model === 'router') {
                part(g, cylinder(8.5, 8.5, 4.8, 32), m.accent);
                part(g, box(11, 0.6, 1.6), m.white, 0, 2.6, 0);
                part(g, box(11, 0.6, 1.6), m.white, 0, 2.6, 0).rotation.y = Math.PI / 2;
            } else if (model === 'server') {
                part(g, box(9.5, 14.5, 9.5), m.accent);
            } else {
                part(g, cylinder(6.5, 6.5, 6.5, 24), m.accent);
            }
        }

        // Style 3: simple shapes
        function shape(model, g, m) {
            if (model === 'router') part(g, octahedron(8.5), m.accent);
            else if (model === 'server') part(g, box(11.5, 11.5, 11.5), m.accent);
            else part(g, sphere(6.8, 24), m.accent);
        }

        // One node: an outer group (positioned by the graph) holding the scaled device and the
        // label, so stretching a device never stretches its hostname/IP text.
        function create(node, style, label) {
            const outer = new THREE.Group();
            const device = new THREE.Group();
            const model = modelOf(node);
            const materialSet = palette(statusOf(node));
            if (style === STYLE_DEVICES) DEVICES[model](device, materialSet);
            else if (style === STYLE_SYMBOLS) symbol(model, device, materialSet);
            else shape(model, device, materialSet);
            device.scale.set(clampScale(node.scaleX || 1), clampScale(node.scaleY || 1), clampScale(node.scaleZ || 1));
            outer.add(device);
            outer.userData.device = device;
            if (label) {
                label.position.y = labelY(device.scale.y);
                outer.add(label);
                outer.userData.label = label;
            }
            return outer;
        }

        function dispose() {
            geometries.forEach(g => g.dispose());
            materials.forEach(m => m.dispose());
            geometries.clear();
            materials.clear();
        }

        return { create, dispose, sizes: () => ({ geometries: geometries.size, materials: materials.size }) };
    }

    // --- remembered style and layout -------------------------------------------------------------

    function readJson(key) {
        try {
            const raw = window.localStorage.getItem(key);
            return raw ? JSON.parse(raw) : null;
        } catch (e) {
            return null;
        }
    }

    function writeJson(key, value) {
        try {
            window.localStorage.setItem(key, JSON.stringify(value));
        } catch (e) {
            // private window or storage full: the layout is simply not remembered
        }
    }

    const styleStore = {
        get() {
            return validStyle(readJson(STYLE_KEY));
        },
        set(style) {
            writeJson(STYLE_KEY, validStyle(style));
        }
    };

    const round = (v) => Math.round(Number(v) * 10) / 10;
    const finite = (v) => typeof v === 'number' && isFinite(v);

    const layoutStore = {
        all() {
            const saved = readJson(LAYOUT_KEY);
            return saved && typeof saved === 'object' && !Array.isArray(saved) ? saved : {};
        },
        // Puts the remembered pin and scale back on the nodes of a new graph
        apply(nodes) {
            const saved = this.all();
            (nodes || []).forEach(node => {
                const entry = saved[node.id];
                if (!entry || typeof entry !== 'object') return;
                if (finite(entry.x) && finite(entry.y) && finite(entry.z)) {
                    node.fx = entry.x;
                    node.fy = entry.y;
                    node.fz = entry.z;
                }
                if (finite(entry.sx) && finite(entry.sy) && finite(entry.sz)) {
                    node.scaleX = clampScale(entry.sx);
                    node.scaleY = clampScale(entry.sy);
                    node.scaleZ = clampScale(entry.sz);
                }
            });
        },
        save(node) {
            if (!node || node.id === undefined || node.id === null) return;
            const saved = this.all();
            const entry = Object.assign({}, saved[node.id], { t: Date.now() });
            if (finite(node.fx) && finite(node.fy) && finite(node.fz)) {
                Object.assign(entry, { x: round(node.fx), y: round(node.fy), z: round(node.fz) });
            }
            if (finite(node.scaleX)) {
                Object.assign(entry, { sx: round(node.scaleX), sy: round(node.scaleY || 1), sz: round(node.scaleZ || 1) });
            }
            saved[node.id] = entry;
            const ids = Object.keys(saved);
            if (ids.length > MAX_LAYOUT_ENTRIES) {
                ids.sort((a, b) => (Number(saved[a].t) || 0) - (Number(saved[b].t) || 0))
                    .slice(0, ids.length - MAX_LAYOUT_ENTRIES)
                    .forEach(id => { delete saved[id]; });
            }
            writeJson(LAYOUT_KEY, saved);
        },
        reset() {
            try {
                window.localStorage.removeItem(LAYOUT_KEY);
            } catch (e) {
                // nothing stored
            }
        }
    };

    // --- mouse controls ----------------------------------------------------------------------------

    // Drag pins a node; the wheel over a node scales it (Shift: height, Alt: width).
    // Returns a function that removes the wheel listener.
    function enableMouseControls(graph, onChange) {
        let hovered = null;
        const canvas = graph.renderer().domElement;

        graph.onNodeHover(node => {
            hovered = node || null;
            canvas.style.cursor = node ? 'grab' : '';
        });

        graph.onNodeDragEnd(node => {
            node.fx = node.x;
            node.fy = node.y;
            node.fz = node.z;
            onChange(node);
        });

        // Capture phase: runs before the camera controls, which would zoom instead
        const onWheel = (event) => {
            const outer = hovered && hovered.__threeObj;
            const device = outer && outer.userData && outer.userData.device;
            if (!device) return;
            event.preventDefault();
            event.stopImmediatePropagation();
            // Shift turns the wheel into a horizontal scroll in some browsers
            const delta = event.deltaY || event.deltaX;
            const step = delta < 0 ? SCALE_STEP : -SCALE_STEP;
            if (event.shiftKey) {
                device.scale.y = clampScale(device.scale.y + step);
            } else if (event.altKey) {
                device.scale.x = clampScale(device.scale.x + step);
            } else {
                const s = clampScale(device.scale.x + step);
                device.scale.set(s, s, s);
            }
            if (outer.userData.label) outer.userData.label.position.y = labelY(device.scale.y);
            hovered.scaleX = device.scale.x;
            hovered.scaleY = device.scale.y;
            hovered.scaleZ = device.scale.z;
            onChange(hovered);
        };
        canvas.addEventListener('wheel', onWheel, { capture: true, passive: false });
        return () => canvas.removeEventListener('wheel', onWheel, { capture: true });
    }

    Omnia.fleet = Omnia.fleet || {};
    Omnia.fleet.infraNodes3d = {
        STYLE_DEVICES,
        STYLE_SYMBOLS,
        STYLE_SHAPES,
        MAX_DETAILED_NODES,
        MAX_LAYOUT_ENTRIES,
        STATUS_COLORS,
        modelOf,
        statusOf,
        effectiveStyle,
        createFactory,
        styleStore,
        layoutStore,
        enableMouseControls
    };
})(window);
