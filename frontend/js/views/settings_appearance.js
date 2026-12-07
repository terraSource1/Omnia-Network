// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Configurazione > Account > Aspetto (session 4n): light, dark or the
// device's own theme. The choice is saved per user (PUT /api/auth/me/theme) and applied at once.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/auth/me/theme';
    const CHOICES = ['light', 'dark', 'system'];

    function renderCard() {
        const current = Omnia.theme.get();
        const labels = {
            light: [t('config.appearance.light'), t('config.appearance.light_desc')],
            dark: [t('config.appearance.dark'), t('config.appearance.dark_desc')],
            system: [t('config.appearance.system'), t('config.appearance.system_desc')]
        };
        const rows = CHOICES.map(id => `
            <label><input type="radio" name="omnia_theme_choice" value="${escapeHTML(id)}" data-on-change="Omnia.settings.appearance.choose" data-args='${escapeHTML(JSON.stringify([id]))}' ${current === id ? 'checked' : ''}>
                <span><strong>${escapeHTML(labels[id][0])}</strong><br><small>${escapeHTML(labels[id][1])}</small></span></label>`).join('');
        return `
            <div class="settings-card" id="cfg-appearance-card">
                <fieldset class="cfg-choice" id="cfg-theme">
                    <legend>${escapeHTML(t('config.appearance.legend'))}</legend>
                    ${rows}
                </fieldset>
            </div>`;
    }

    // Applied first (no reload), then saved for the account; a refused save is said and the page keeps the choice
    async function choose(id) {
        if (!CHOICES.includes(id)) return;
        Omnia.theme.set(id);
        try {
            await Omnia.api.put(API, { theme: id });
            if (typeof window.showToast === 'function') window.showToast(t('config.appearance.saved'), 'success');
        } catch (e) {
            if (typeof window.showToast === 'function') window.showToast(t('config.appearance.save_error'), 'error');
        }
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderAppearanceCard = renderCard;
    Omnia.settings.appearance = { choose };
})(window);
