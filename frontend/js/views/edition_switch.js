// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Settings › System › Edition (ADR 0001, section 10): the switch between private use and company is
// reversible. Private → company stays on "Your home network" (setup_home.js, it needs the company
// name); this card is the way back, for an Administrator of a company install:
//   PUT /api/system/install-kind {install_kind: 'private'}   (the stored company name is kept)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/system/install-kind';
    const esc = value => window.escapeHTML(String(value === null || value === undefined ? '' : value));
    const toast = (message, type) => { if (typeof window.showToast === 'function') window.showToast(message, type || 'success'); };

    function renderCard() {
        return `<div class="settings-card-header"><div>
                    <h3><span>🏠</span> ${esc(t('edition.title'))}</h3>
                    <p>${esc(t('edition.company_now'))}</p>
                </div></div>
                <p class="neighbour-hint">${esc(t('edition.back_hint'))}</p>
                <button type="button" class="btn btn-sm" data-on-click="Omnia.edition.toPrivate">${esc(t('edition.to_private'))}</button>`;
    }

    // The way back: a confirmation, the call, then a full reload (the menu and the home page change)
    async function toPrivate() {
        const yes = await window.showConfirmDialog({
            title: t('edition.confirm_title'),
            message: t('edition.confirm_message'),
            confirmText: t('edition.confirm_button'),
            icon: '🏠'
        });
        if (!yes) return false;
        try {
            await Omnia.api.put(API, { install_kind: 'private' });
        } catch (e) {
            toast(t('edition.error'), 'error');
            return false;
        }
        toast(t('edition.done'));
        window.location.reload();
        return true;
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderEditionCard = renderCard;
    Omnia.edition = { toPrivate, renderCard };
})(window);
