// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia-Network - Universal Interactive Guided Tour Subsystem
// Architecture: Explains Global Enterprise Capabilities & Platform Lifecycle
// Texts come from the locale files (tour.* keys)

(function() {
    let currentStepIndex = 0;
    let overlayEl = null;
    let highlightEl = null;
    let cardEl = null;

    // Tour steps: highlighted element and locale key prefix (tour.stepN.title / .body / .badge)
    const TOUR_STEPS = [
        { targetSelector: '#topbar-search-trigger', key: 'tour.step1' },
        { targetSelector: '.sidebar', key: 'tour.step2' },
        { targetSelector: '#sidebar-nav', key: 'tour.step3' },
        { targetSelector: '#topbar-notification-btn', key: 'tour.step4' },
        { targetSelector: '.nav-buttons', key: 'tour.step5' },
        { targetSelector: '#topbar-user-profile-wrapper', key: 'tour.step6' }
    ];

    function getActiveSteps() {
        return TOUR_STEPS;
    }

    function createTourElements() {
        if (overlayEl) return;

        overlayEl = document.createElement('div');
        overlayEl.className = 'omnia-tour-overlay';
        overlayEl.id = 'omnia-tour-overlay';

        highlightEl = document.createElement('div');
        highlightEl.className = 'omnia-tour-highlight-box';
        highlightEl.id = 'omnia-tour-highlight-box';

        cardEl = document.createElement('div');
        cardEl.className = 'omnia-tour-card';
        cardEl.id = 'omnia-tour-card';

        document.body.appendChild(overlayEl);
        document.body.appendChild(highlightEl);
        document.body.appendChild(cardEl);

        overlayEl.addEventListener('click', () => window.OmniaTour.stop());
    }

    function positionTourStep(step) {
        const target = step.targetSelector ? document.querySelector(step.targetSelector) : null;

        if (target && target.offsetParent !== null && target.style.display !== 'none') {
            const rect = target.getBoundingClientRect();
            highlightEl.style.display = 'block';
            highlightEl.style.top = `${Math.max(0, rect.top - 6)}px`;
            highlightEl.style.left = `${Math.max(0, rect.left - 6)}px`;
            highlightEl.style.width = `${rect.width + 12}px`;
            highlightEl.style.height = `${rect.height + 12}px`;

            // Position card smoothly near the element
            let cardTop = rect.bottom + 16;
            let cardLeft = rect.left;

            if (cardTop + 260 > window.innerHeight) {
                cardTop = Math.max(20, rect.top - 260);
            }
            if (cardLeft + 400 > window.innerWidth) {
                cardLeft = Math.max(20, window.innerWidth - 420);
            }

            cardEl.style.top = `${cardTop}px`;
            cardEl.style.left = `${cardLeft}px`;
        } else {
            // Centered fallback dialog
            highlightEl.style.display = 'none';
            cardEl.style.top = '22vh';
            cardEl.style.left = 'calc(50vw - 200px)';
        }

        renderCardContent(step);
    }

    function renderCardContent(step) {
        const steps = getActiveSteps();
        const isFirst = currentStepIndex === 0;
        const isLast = currentStepIndex === steps.length - 1;

        const badge = t('tour.badge', { step: currentStepIndex + 1, total: steps.length, label: t(`${step.key}.badge`) });

        cardEl.innerHTML = `
            <div class="omnia-tour-card-header">
                <span class="omnia-tour-step-badge">${badge}</span>
                <button class="btn btn-ghost btn-icon" type="button" data-on-click="OmniaTour.stop" title="${t('tour.close')}">✕</button>
            </div>
            <h3 class="omnia-tour-title us-m-0-0-8px-0 us-fs-1_08rem us-fw-700 us-c-fg-slate-900 us-ls-0_01em">${t(`${step.key}.title`)}</h3>
            <div class="omnia-tour-body us-fs-0_86rem us-c-fg-slate-700 us-lh-1_5 us-mb-18px">${t(`${step.key}.body`)}</div>
            <div class="omnia-tour-footer us-d-flex us-ai-center us-jc-space-between us-bt-1px-solid-ln-slate-100 us-pt-12px">
                <button type="button" class="btn btn-sm" data-on-click="OmniaTour.stop">${t('tour.skip')}</button>
                <div class="omnia-tour-btn-group us-d-flex us-gap-8px">
                    ${!isFirst ? `<button type="button" class="btn btn-sm" data-on-click="OmniaTour.prev">${t('tour.back')}</button>` : ''}
                    <button type="button" class="btn btn-sm btn-primary" data-on-click="OmniaTour.next">
                        ${t(isLast ? 'tour.finish' : 'tour.next')}
                    </button>
                </div>
            </div>
        `;
    }

    window.OmniaTour = {
        start: function() {
            createTourElements();
            currentStepIndex = 0;
            overlayEl.style.display = 'block';
            cardEl.style.display = 'block';
            const steps = getActiveSteps();
            positionTourStep(steps[currentStepIndex]);
        },
        next: function() {
            const steps = getActiveSteps();
            if (currentStepIndex < steps.length - 1) {
                currentStepIndex++;
                positionTourStep(steps[currentStepIndex]);
            } else {
                window.OmniaTour.stop(true);
            }
        },
        prev: function() {
            const steps = getActiveSteps();
            if (currentStepIndex > 0) {
                currentStepIndex--;
                positionTourStep(steps[currentStepIndex]);
            }
        },
        stop: function(markCompleted = false) {
            if (overlayEl) overlayEl.style.display = 'none';
            if (highlightEl) highlightEl.style.display = 'none';
            if (cardEl) cardEl.style.display = 'none';
            if (markCompleted) {
                localStorage.setItem('omnia_tour_completed', 'true');
            }
        }
    };

    // Auto-prompt on first user visit after 2.5 seconds
    window.addEventListener('DOMContentLoaded', () => {
        if (!localStorage.getItem('omnia_tour_completed')) {
            setTimeout(() => {
                const spotlightBackdrop = document.getElementById('omnia-spotlight-backdrop');
                if (!spotlightBackdrop || spotlightBackdrop.style.display !== 'flex') {
                    window.OmniaTour.start();
                }
            }, 2500);
        }
    });

})();
