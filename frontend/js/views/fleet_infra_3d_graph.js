// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - 3D graph of the network infrastructure (Three.js & ForceGraph3D); device models in fleet_infra_nodes3d.js
// Conforme alla regola architetturale: < 500 righe
(function(window) {
    'use strict';

    // Whether the browser can open a WebGL context (none without graphics acceleration)
    function webglAvailable() {
        try {
            const canvas = document.createElement('canvas');
            return !!(canvas.getContext('webgl2') || canvas.getContext('webgl'));
        } catch (e) {
            return false;
        }
    }

    // Safeguard THREE.Timer for 3d-force-graph compatibility
    if (window.THREE && !window.THREE.Timer) {
        window.THREE.Timer = class {
            constructor() {
                this._previousTime = 0;
                this._currentTime = 0;
                this._startTime = performance.now();
                this._delta = 0;
                this._elapsed = 0;
                this._timescale = 1;
                this._document = null;
                this._pageVisibilityHandler = null;
            }
            connect(e) {
                this._document = e;
                if (e && typeof e.hidden !== 'undefined') {
                    this._pageVisibilityHandler = () => {};
                    e.addEventListener('visibilitychange', this._pageVisibilityHandler, false);
                }
            }
            disconnect() {
                if (this._pageVisibilityHandler && this._document) {
                    this._document.removeEventListener('visibilitychange', this._pageVisibilityHandler);
                    this._pageVisibilityHandler = null;
                }
                this._document = null;
            }
            getDelta() { return this._delta / 1000; }
            getElapsed() { return this._elapsed / 1000; }
            getTimescale() { return this._timescale; }
            setTimescale(e) { this._timescale = e; return this; }
            reset() { this._currentTime = performance.now() - this._startTime; return this; }
            dispose() { this.disconnect(); }
            update(e) {
                this._previousTime = this._currentTime;
                this._currentTime = (e !== undefined ? e : performance.now()) - this._startTime;
                this._delta = (this._currentTime - this._previousTime) * this._timescale;
                this._elapsed += this._delta;
                return this;
            }
        };
    }

    // Leaves the 3D view: stops the render loop and frees the GPU resources of the previous engine
    let activeEngine = null;

    class Infra3DGraphEngine {
        constructor(containerId, options = {}) {
            this.container = document.getElementById(containerId);
            this.options = options;
            this.graph = null;
            this.nodes = [];
            this.links = [];
            this.isFrozen = false;
            this.isDagMode = false;
            this.style = Omnia.fleet.infraNodes3d.styleStore.get();
            this.factory = null;
            this.labelsById = new Map();
            this.cleanups = [];
        }

        init(graphData) {
            if (!this.container) return;
            if (activeEngine && activeEngine !== this) activeEngine.destroy();
            activeEngine = this;
            this.nodes = graphData.nodes || [];
            this.links = graphData.links || [];
            Omnia.fleet.infraNodes3d.layoutStore.apply(this.nodes);

            // Clear previous canvas
            this.container.innerHTML = '';

            const THREE = window.THREE;

            if (typeof window.ForceGraph3D !== 'function') {
                console.warn('[Infra3DGraphEngine] 3D Force Graph library not loaded yet.');
                return;
            }

            const elem = document.createElement('div');
            elem.className = 'infra-graph-host';
            this.container.appendChild(elem);

            const self = this;
            this.factory = Omnia.fleet.infraNodes3d.createFactory(THREE);

            // a computer without graphics acceleration has no WebGL: a message, not a black box
            const noWebgl = () => {
                this.graph = null;
                this.container.innerHTML = `<p class="infra-empty-state">${escapeHTML(t('infra.3d.no_webgl'))}</p>`;
            };
            if (!webglAvailable()) return noWebgl();
            try {
                this.graph = window.ForceGraph3D()(elem);
            } catch (e) {
                console.warn('[Infra3DGraphEngine] WebGL not available:', e);
                return noWebgl();
            }
            this.graph
                .graphData({ nodes: this.nodes, links: this.links })
                .backgroundColor('#0f172a')
                .showNavInfo(false)
                .cooldownTicks(100)
                .nodeThreeObject(node => self.makeNode(node))
                // Camera Fly-To on left click
                .onNodeClick((node) => {
                    self.flyToNode(node);
                    if (typeof self.options.onNodeSelect === 'function') {
                        self.options.onNodeSelect(node);
                    }
                })
                // Context menu on right click
                .onNodeRightClick((node, event) => {
                    if (event && typeof event.preventDefault === 'function') {
                        event.preventDefault();
                    }
                    if (typeof self.options.onNodeContextMenu === 'function') {
                        self.options.onNodeContextMenu(node, event);
                    }
                })
                // Links only say which device reaches the gateway: no traffic is measured here
                .linkColor(() => 'rgba(56, 189, 248, 0.35)')
                .linkWidth(() => 1.2);
            // The canvas takes the container's size, not the window's (otherwise the map is off-centre)
            if (this.container.clientWidth > 0) {
                this.graph.width(this.container.clientWidth).height(this.container.clientHeight);
            }

            // Lights for the device materials
            const scene = this.graph.scene();
            if (scene && !scene.userData.omniaLightsAdded) {
                scene.add(new THREE.HemisphereLight(0x7dd3fc, 0x081020, 1.1));
                const dirLight = new THREE.DirectionalLight(0xffffff, 2.0);
                dirLight.position.set(100, 150, 120);
                scene.add(dirLight);
                scene.userData.omniaLightsAdded = true;
            }

            // Drag pins a node, the wheel scales it; both are remembered per node
            const layout = Omnia.fleet.infraNodes3d.layoutStore;
            this.cleanups.push(Omnia.fleet.infraNodes3d.enableMouseControls(this.graph, node => layout.save(node)));

            const onResize = () => {
                if (self.graph && self.container) {
                    self.graph.width(self.container.clientWidth);
                    self.graph.height(self.container.clientHeight);
                    self.centerGraph(300);
                }
            };
            window.addEventListener('resize', onResize);
            this.cleanups.push(() => window.removeEventListener('resize', onResize));

            // The router replaces the view's children when the user moves on: free everything then
            const viewArea = this.container.closest('.content-view');
            if (viewArea && typeof MutationObserver === 'function') {
                const observer = new MutationObserver(() => {
                    if (!self.container.isConnected) self.destroy();
                });
                observer.observe(viewArea, { childList: true });
                this.cleanups.push(() => observer.disconnect());
            }

            // Initial camera centering: mathematically center all nodes
            this.graph.onEngineStop(() => {
                self.centerGraph(600);
            });

            // Smooth progressive centering as the force simulation stabilizes
            [[350, 700], [800, 600], [1600, 500], [2600, 400]].forEach(([delay, duration]) => {
                setTimeout(() => { if (self.graph) self.centerGraph(duration); }, delay);
            });
        }

        // The 3D object of one node: its device model and the hostname/IP label below it
        makeNode(node) {
            const nodes3d = Omnia.fleet.infraNodes3d;
            const style = nodes3d.effectiveStyle(this.style, this.nodes.length);
            const label = this.makeLabel(node);
            const previous = this.labelsById.get(node.id);
            if (previous) disposeLabel(previous);
            if (label) this.labelsById.set(node.id, label);
            return this.factory.create(node, style, label);
        }

        makeLabel(node) {
            if (typeof window.SpriteText !== 'function') return null;
            const sprite = new window.SpriteText(`${node.hostname}\n[${node.ip}]`);
            sprite.color = Omnia.fleet.infraNodes3d.statusOf(node) === 'critical' ? '#f87171' : '#93c5fd';
            sprite.textHeight = 3.2;
            return sprite;
        }

        // Style picked in the view (1 devices, 2 symbols, 3 shapes); remembered in this browser
        setStyle(style) {
            Omnia.fleet.infraNodes3d.styleStore.set(style);
            this.style = Omnia.fleet.infraNodes3d.styleStore.get();
            this.rebuildObjects();
            return this.style;
        }

        // Forgets every pinned position and size, then lets the layout settle again
        resetLayout() {
            Omnia.fleet.infraNodes3d.layoutStore.reset();
            this.nodes.forEach(node => {
                delete node.fx; delete node.fy; delete node.fz;
                delete node.scaleX; delete node.scaleY; delete node.scaleZ;
            });
            this.rebuildObjects();
            if (this.graph) this.graph.d3ReheatSimulation();
        }

        rebuildObjects() {
            if (!this.graph || !this.factory) return;
            const previous = this.factory;
            this.factory = Omnia.fleet.infraNodes3d.createFactory(window.THREE);
            this.graph.nodeThreeObject(node => this.makeNode(node));
            previous.dispose();
        }

        destroy() {
            this.cleanups.splice(0).forEach(fn => fn());
            if (this.graph) {
                if (typeof this.graph.pauseAnimation === 'function') this.graph.pauseAnimation();
                if (typeof this.graph._destructor === 'function') this.graph._destructor();
                this.graph = null;
            }
            this.labelsById.forEach(disposeLabel);
            this.labelsById.clear();
            if (this.factory) this.factory.dispose();
            this.factory = null;
            if (activeEngine === this) activeEngine = null;
        }

        centerGraph(duration = 800) {
            if (!this.graph) return;

            let cX = 0, cY = 0, cZ = 0;
            let maxSpan = 150;
            let foundBounds = false;

            // 1. First priority: ForceGraph3D's internal Three.js scene bounding box
            if (typeof this.graph.getGraphBbox === 'function') {
                try {
                    const bbox = this.graph.getGraphBbox();
                    if (bbox && bbox.x && bbox.y && bbox.z &&
                        isFinite(bbox.x[0]) && isFinite(bbox.x[1]) &&
                        isFinite(bbox.y[0]) && isFinite(bbox.y[1])) {
                        cX = (bbox.x[0] + bbox.x[1]) / 2;
                        cY = (bbox.y[0] + bbox.y[1]) / 2;
                        cZ = (bbox.z[0] + bbox.z[1]) / 2;
                        const spanX = bbox.x[1] - bbox.x[0];
                        const spanY = bbox.y[1] - bbox.y[0];
                        const spanZ = bbox.z[1] - bbox.z[0];
                        maxSpan = Math.max(spanX, spanY, spanZ, 80);
                        foundBounds = true;
                    }
                } catch (err) {
                    console.warn('[Infra3DGraphEngine] getGraphBbox calculation fallback:', err);
                }
            }

            // 2. Second priority: Compute bounding box from active node coordinates
            if (!foundBounds) {
                const currentData = (this.graph.graphData && this.graph.graphData()) || {};
                const activeNodes = (currentData.nodes && currentData.nodes.length > 0) ? currentData.nodes : (this.nodes || []);
                let minX = Infinity, maxX = -Infinity;
                let minY = Infinity, maxY = -Infinity;
                let minZ = Infinity, maxZ = -Infinity;
                let validCount = 0;

                for (const n of activeNodes) {
                    if (typeof n.x === 'number' && !isNaN(n.x)) {
                        minX = Math.min(minX, n.x);
                        maxX = Math.max(maxX, n.x);
                        minY = Math.min(minY, n.y);
                        maxY = Math.max(maxY, n.y);
                        minZ = Math.min(minZ, n.z);
                        maxZ = Math.max(maxZ, n.z);
                        validCount++;
                    }
                }

                if (validCount > 0) {
                    cX = (minX + maxX) / 2;
                    cY = (minY + maxY) / 2;
                    cZ = (minZ + maxZ) / 2;
                    const spanX = maxX - minX;
                    const spanY = maxY - minY;
                    const spanZ = maxZ - minZ;
                    maxSpan = Math.max(spanX, spanY, spanZ, 80);
                    foundBounds = true;
                }
            }

            if (!foundBounds) {
                cX = 0; cY = 30; cZ = 0; maxSpan = 220;
            }

            // Close enough that the device models of a small network stay readable
            const targetY = cY;
            const targetX = cX;
            const targetZ = cZ;
            const dist = Math.max(maxSpan * 1.5 + 60, 200);

            // Direct orthogonal Z-axis positioning directly facing (targetX, targetY, targetZ)
            this.graph.cameraPosition(
                { x: targetX, y: targetY, z: targetZ + dist },
                { x: targetX, y: targetY, z: targetZ },
                duration
            );

            // Synchronize controls target directly to eliminate any stale offset
            const controls = typeof this.graph.controls === 'function' ? this.graph.controls() : null;
            if (controls && controls.target) {
                controls.target.set(targetX, targetY, targetZ);
                if (typeof controls.update === 'function') {
                    controls.update();
                }
            }
        }

        flyToNode(node) {
            if (!this.graph || !node) return;
            const distance = 140;
            const distRatio = 1 + distance / Math.hypot(node.x, node.y, node.z);
            this.graph.cameraPosition(
                { x: node.x * distRatio, y: node.y * distRatio + 20, z: node.z * distRatio },
                { x: node.x, y: node.y, z: node.z },
                1200
            );
        }

        toggleFreeze() {
            this.isFrozen = !this.isFrozen;
            if (this.graph) {
                if (this.isFrozen) {
                    this.graph.pauseAnimation();
                } else {
                    this.graph.resumeAnimation();
                }
            }
            return this.isFrozen;
        }

        toggleDagMode() {
            this.isDagMode = !this.isDagMode;
            if (this.graph) {
                this.graph.dagMode(this.isDagMode ? 'td' : null);
            }
            return this.isDagMode;
        }

        refreshGraph() {
            if (this.graph) {
                this.graph.graphData({ nodes: this.nodes, links: this.links });
            }
        }

        updateData(newData) {
            this.nodes = newData.nodes || [];
            this.links = newData.links || [];
            Omnia.fleet.infraNodes3d.layoutStore.apply(this.nodes);
            this.refreshGraph();
        }
    }

    function disposeLabel(sprite) {
        if (!sprite || !sprite.material) return;
        if (sprite.material.map) sprite.material.map.dispose();
        sprite.material.dispose();
    }

    Omnia.fleet.InfraGraphEngine = Infra3DGraphEngine;
})(window);
