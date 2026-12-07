// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Universal Monitor Auto-Adaptation Engine
// Architettura Universale: garantisce adattamento dinamico perfetto su qualsiasi schermo
// (Laptop 13"/14"/15.6", Desktop 24"/27", Ultrawide, TV) senza overflow e senza tagliare alcun elemento.

(function(window, document) {
    'use strict';

    const STORAGE_KEY = 'omnia_screen_scale_mode';
    const PREFERRED_SCALE_KEY = 'omnia_screen_custom_scale';

    const OmniaScreenAdapter = {
        mode: localStorage.getItem(STORAGE_KEY) || 'auto', // 'auto' | 'manual'
        customScale: parseFloat(localStorage.getItem(PREFERRED_SCALE_KEY)) || 1.0,
        currentScale: 1.0,
        resizeTimeout: null,

        init() {
            this.applyAdaptiveScale();
            this.bindEvents();
            this.updateBadge();
        },

        bindEvents() {
            // Re-calcola in tempo reale al resize della finestra con debouncing
            window.addEventListener('resize', () => {
                if (this.resizeTimeout) clearTimeout(this.resizeTimeout);
                this.resizeTimeout = setTimeout(() => {
                    this.applyAdaptiveScale();
                }, 100);
            });

            // Re-calcola all'ingresso/uscita dallo schermo intero (F11)
            document.addEventListener('fullscreenchange', () => {
                setTimeout(() => this.applyAdaptiveScale(), 150);
            });

            // Adatta se cambia l'orientamento (es. convertibili/tablet)
            window.addEventListener('orientationchange', () => {
                setTimeout(() => this.applyAdaptiveScale(), 200);
            });

            // Ascolta variazioni DPI (es. spostamento finestra tra monitor laptop e monitor esterno 27")
            try {
                const mediaQuery = window.matchMedia('(resolution: ' + window.devicePixelRatio + 'dppx)');
                if (mediaQuery && mediaQuery.addEventListener) {
                    mediaQuery.addEventListener('change', () => {
                        if (this.mode === 'auto') {
                            this.applyAdaptiveScale();
                        }
                    });
                }
            } catch (e) {}
        },

        calculateOptimalScale() {
            const w = window.innerWidth;
            const h = window.innerHeight;
            const dpr = window.devicePixelRatio || 1;

            // Scala dimensionale precisa per categoria di schermo:
            let scale = 1.0;

            if (h <= 630) {
                // Laptop compatti o con barre browser spesse (768p o 1080p con 150% scaling)
                scale = 0.80;
            } else if (h <= 740) {
                // Laptop standard 1080p con 125% scaling (viewport ~680px)
                scale = 0.85;
            } else if (h <= 830) {
                // Laptop ad alta risoluzione o desktop compatti
                scale = 0.90;
            } else if (h <= 900) {
                scale = 0.95;
            } else if (h >= 1250 && w >= 2200) {
                // Grandi monitor Ultrawide / 4K / Schermi 27"+
                scale = 1.10;
            } else {
                // Monitor Desktop Full HD standard (1080p a 100% scaling, es. Monitor 27 pollici)
                scale = 1.00;
            }

            // Controllo orizzontale di sicurezza per display molto stretti
            if (w < 1250 && scale > 0.82) {
                scale = 0.82;
            } else if (w < 1400 && scale > 0.88) {
                scale = 0.88;
            }

            return scale;
        },

        applyAdaptiveScale() {
            const w = window.innerWidth;
            const h = window.innerHeight;
            const dpr = window.devicePixelRatio || 1;

            if (this.mode === 'auto') {
                this.currentScale = this.calculateOptimalScale();
            } else {
                this.currentScale = this.customScale;
            }

            // Mantiene scala 1.0 nativa per evitare disallineamenti di coordinate in Chromium Linux
            try {
                if (document.body && 'zoom' in document.body.style) {
                    document.body.style.zoom = 1.0;
                }
            } catch (err) {
                console.warn('[ScreenAdapter] Zoom non supportato:', err);
            }

            // Assicura che la finestra non sia mai scrollata verticalmente
            window.scrollTo(0, 0);
            if (document.body) document.body.scrollTop = 0;
            if (document.documentElement) document.documentElement.scrollTop = 0;

            // Variabili CSS e attributi per regole di layout fluido
            document.documentElement.style.setProperty('--omnia-zoom', '1.0');
            document.documentElement.style.setProperty('--viewport-width', `${w}px`);
            document.documentElement.style.setProperty('--viewport-height', `${h}px`);

            const isCompactHeight = h <= 740;
            const isLaptop = (w <= 1600 && h <= 800) || (dpr > 1.1 && w <= 1650);
            const isUltrawide = w >= 2000;

            document.documentElement.setAttribute('data-screen-fit', this.mode);
            document.documentElement.setAttribute('data-screen-compact-h', isCompactHeight ? 'true' : 'false');
            document.documentElement.setAttribute('data-screen-laptop', isLaptop ? 'true' : 'false');
            document.documentElement.setAttribute('data-screen-ultrawide', isUltrawide ? 'true' : 'false');

            this.updateBadge();
        },

        setScaleMode(mode, customVal) {
            this.mode = mode;
            localStorage.setItem(STORAGE_KEY, mode);
            if (customVal !== undefined) {
                this.customScale = parseFloat(customVal);
                localStorage.setItem(PREFERRED_SCALE_KEY, this.customScale);
            }
            this.applyAdaptiveScale();
            this.updateBadge();
            if (typeof showToast === 'function') {
                const percent = Math.round(this.currentScale * 100);
                const modeLabel = t(mode === 'auto' ? 'screen.adapter.mode_auto_toast' : 'screen.adapter.mode_fixed_toast');
                showToast(t('screen.adapter.toast', { mode: modeLabel, percent }), 'info');
            }
        },

        updateBadge() {
            const badge = document.getElementById('screen-scale-badge');
            if (badge) {
                const percent = Math.round(this.currentScale * 100);
                if (this.mode === 'auto') {
                    badge.innerHTML = `<span class="us-c-fg-green-600 us-fw-800">⚡</span> Auto ${percent}%`;
                    badge.title = `Modalità Automatica attiva. Adattato a questo monitor (${window.innerWidth}×${window.innerHeight}px). Scala ideale: ${percent}%`;
                } else {
                    badge.innerHTML = `<span class="us-c-fg-blue-600">🖥️</span> ${percent}%`;
                    badge.title = `Modalità Manuale (${percent}%). Clicca per attivare l'adattamento automatico universale.`;
                }
            }
        },

        openDisplayModal() {
            const w = window.innerWidth;
            const h = window.innerHeight;
            const screenW = window.screen.width;
            const screenH = window.screen.height;
            const dpr = window.devicePixelRatio || 1;
            const percent = Math.round(this.currentScale * 100);
            const isFullscreen = !!document.fullscreenElement;

            const t_title = t('display_settings_title');
            const t_desc = t('display_settings_desc');

            const overlay = document.getElementById('modal-overlay');
            const contentArea = document.getElementById('modal-content-area');
            if (!overlay || !contentArea) return;

            contentArea.innerHTML = `
                <div class="us-d-flex us-jc-space-between us-ai-center us-bb-1px-solid-glass-border us-pb-12px us-mb-16px">
                    <div class="us-d-flex us-ai-center us-gap-10px">
                        <span class="us-fs-1_6rem">🖥️</span>
                        <div>
                            <h2 class="us-fs-1_25rem us-fw-800 us-m-0 us-c-text-primary">${t_title}</h2>
                            <p class="us-fs-0_82rem us-c-text-secondary us-m-0">${t_desc}</p>
                        </div>
                    </div>
                    <button class="btn btn-ghost btn-icon" data-on-click="closeModal" aria-label="${t('close')}">✕</button>
                </div>

                <!-- Scheda Rilevamento Hardware Monitor -->
                <div class="us-bg-bg-slate-100 us-b-1px-solid-ln-slate-200 us-r-12px us-p-14px us-mb-16px">
                    <div class="us-d-flex us-jc-space-between us-ai-center us-mb-8px">
                        <span class="us-fw-700 us-fs-0_88rem us-c-fg-slate-800">${t('screen.adapter.detected')}</span>
                        <span class="screen-mode-badge ${this.mode === 'auto' ? 'is-auto' : 'is-manual'}">
                            ${t(this.mode === 'auto' ? 'screen.adapter.badge_auto' : 'screen.adapter.badge_manual')}
                        </span>
                    </div>
                    <div class="us-d-grid us-gtc-repeat-auto-fit-minmax-130px-1fr us-gap-8px us-fs-0_82rem">
                        <div class="us-bg-bg-white us-p-8px us-r-8px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500 us-fs-0_72rem">${t('screen.adapter.screen_resolution')}</div>
                            <div class="us-fw-800 us-fs-0_90rem us-c-fg-slate-900">${screenW} × ${screenH} px</div>
                        </div>
                        <div class="us-bg-bg-white us-p-8px us-r-8px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500 us-fs-0_72rem">${t('screen.adapter.browser_space')}</div>
                            <div class="us-fw-800 us-fs-0_90rem us-c-fg-blue-600">${w} × ${h} px</div>
                        </div>
                        <div class="us-bg-bg-white us-p-8px us-r-8px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500 us-fs-0_72rem">${t('screen.adapter.os_zoom')}</div>
                            <div class="us-fw-800 us-fs-0_90rem us-c-fg-slate-900">${Math.round(dpr * 100)}%</div>
                        </div>
                        <div class="us-bg-bg-white us-p-8px us-r-8px us-b-1px-solid-ln-slate-200">
                            <div class="us-c-fg-slate-500 us-fs-0_72rem">${t('screen.adapter.applied_scale')}</div>
                            <div class="us-fw-800 us-fs-0_90rem us-c-fg-green-600">${percent}%</div>
                        </div>
                    </div>
                </div>

                <!-- Opzione Consigliata: Auto-Adattamento Universale -->
                <div class="us-mb-16px">
                    <button class="btn btn-choice" data-on-click="chooseScaleMode" data-args='["auto"]' aria-pressed="${this.mode === 'auto' ? 'true' : 'false'}">
                        <div>
                            <div class="us-fw-800 us-fs-0_95rem us-c-fg-slate-800">${t('screen.adapter.auto_title')}</div>
                            <div class="us-fs-0_80rem us-c-fg-slate-500 us-mt-2px">
                                ${t('screen.adapter.auto_desc')}
                            </div>
                        </div>
                        <span class="us-fs-1_3rem us-fw-900 us-c-fg-green-600 us-ml-12px">${this.mode === 'auto' ? '✓' : ''}</span>
                    </button>
                </div>

                <!-- Preset Rapidi Manuali -->
                <div class="us-mb-18px">
                    <label class="us-d-block us-fw-700 us-fs-0_85rem us-mb-6px us-c-fg-slate-600">
                        ${t('screen.adapter.manual_label')}
                    </label>
                    <div class="us-d-grid us-gtc-repeat-4-1fr us-gap-8px">
                        <button class="btn btn-choice-stack" data-on-click="chooseScaleMode" data-args='["manual", 0.80]' aria-pressed="${this.mode === 'manual' && this.customScale === 0.80 ? 'true' : 'false'}">
                            80%<br><span class="us-fs-0_70rem us-fw-400">${t('screen.adapter.preset_compact')}</span>
                        </button>
                        <button class="btn btn-choice-stack" data-on-click="chooseScaleMode" data-args='["manual", 0.85]' aria-pressed="${this.mode === 'manual' && this.customScale === 0.85 ? 'true' : 'false'}">
                            85%<br><span class="us-fs-0_70rem us-fw-400">Laptop</span>
                        </button>
                        <button class="btn btn-choice-stack" data-on-click="chooseScaleMode" data-args='["manual", 1.0]' aria-pressed="${this.mode === 'manual' && this.customScale === 1.0 ? 'true' : 'false'}">
                            100%<br><span class="us-fs-0_70rem us-fw-400">Desktop 27"</span>
                        </button>
                        <button class="btn btn-choice-stack" data-on-click="chooseScaleMode" data-args='["manual", 1.10]' aria-pressed="${this.mode === 'manual' && this.customScale === 1.10 ? 'true' : 'false'}">
                            110%<br><span class="us-fs-0_70rem us-fw-400">${t('screen.adapter.preset_big')}</span>
                        </button>
                    </div>
                </div>

                <!-- Modalità Schermo Intero Immagine Piena -->
                <div class="us-bg-rgba-37-99-235-0_05 us-b-1px-dashed-rgba-37-99-235-0_3 us-r-12px us-p-12px-14px us-d-flex us-jc-space-between us-ai-center us-mb-16px">
                    <div>
                        <div class="us-fw-800 us-fs-0_90rem us-c-fg-slate-800">${t('screen.adapter.fullscreen_title')}</div>
                        <div class="us-fs-0_76rem us-c-fg-slate-500">${t('screen.adapter.fullscreen_desc')}</div>
                    </div>
                    <button class="btn btn-primary" data-on-click="toggleFullScreenAndCloseModal">
                        ${t(isFullscreen ? 'screen.adapter.fullscreen_exit' : 'screen.adapter.fullscreen_enter')}
                    </button>
                </div>

                <div class="us-d-flex us-jc-flex-end">
                    <button class="btn" data-on-click="closeModal">${t('screen.adapter.close')}</button>
                </div>
            `;

            overlay.style.display = 'flex';
        }
    };

    window.OmniaScreenAdapter = OmniaScreenAdapter;
    window.toggleDisplayScaleModal = () => OmniaScreenAdapter.openDisplayModal();
    // Buttons of the display modal: apply the choice, then close the modal
    window.chooseScaleMode = function(...modeArgs) {
        window.OmniaScreenAdapter.setScaleMode(...modeArgs);
        closeModal();
    };
    window.toggleFullScreenAndCloseModal = function() {
        toggleFullScreen();
        closeModal();
    };

    // Avvia immediatamente l'adattamento prima del render dei componenti
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => OmniaScreenAdapter.init());
    } else {
        OmniaScreenAdapter.init();
    }

})(window, document);
