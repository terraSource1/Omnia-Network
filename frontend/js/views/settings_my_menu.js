// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings → "My menu" (session 19b): each user hides the left-menu entries
// they do not use. The choice is kept on the server (GET/PUT /api/auth/me/menu), per user.
// It only ever hides: the entries offered are the ones the user may already open
// (Omnia.access.canOpenView, the server's allowed_areas) and a hidden view still opens from an
// alert, the search or the command palette. The first view and Settings always stay.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const API = '/api/auth/me/menu';
    // never hidden (backend/src/user_menu.rs LOCKED_KEYS); Settings is the separate button below the menu
    const LOCKED = ['monitor-struttura'];

    let hidden = [];
    let busy = false;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success');
    }

    // only keys of the menu (the server refuses others)
    function cleanList(list) {
        const known = Omnia.nav.menuItems().map(item => item.key);
        return Array.isArray(list) ? list.filter(key => known.includes(key) && !LOCKED.includes(key)) : [];
    }

    function isMenuHidden(key) {
        return hidden.includes(key);
    }

    function redrawMenu() {
        if (typeof window.renderSidebar === 'function') window.renderSidebar();
    }

    // Read once after login; without an answer the whole menu stays
    async function loadMenuPrefs() {
        try {
            const data = await Omnia.api.get(API);
            hidden = cleanList(data && data.hidden);
        } catch (e) {
            hidden = [];
            return;
        }
        redrawMenu();
    }

    // The entries this user may open, as the menu would draw them without any choice
    function offeredItems() {
        return Omnia.nav.menuItems().filter(item => item.visible
            && (typeof Omnia.access.canOpenView !== 'function' || Omnia.access.canOpenView(item.action)));
    }

    // Settings → My menu and the dialog of the top bar's user menu can both be in the page
    function roots() {
        return Array.from(document.querySelectorAll('.my-menu-root'));
    }

    function rowHtml(item) {
        const locked = LOCKED.includes(item.key);
        const shown = locked || !isMenuHidden(item.key);
        return `
            <li class="my-menu-row ${shown ? '' : 'my-menu-row-hidden'}">
                <label class="my-menu-switch">
                    <input type="checkbox" role="switch" ${shown ? 'checked' : ''} ${locked || busy ? 'disabled' : ''}
                           aria-label="${esc(t('settings.my_menu.show_label', { name: item.label }))}"
                           data-on-change="Omnia.settings.myMenu.toggle" data-args="${esc(JSON.stringify([item.key, '$checked']))}">
                    <span class="my-menu-name">${esc(item.label)}</span>
                </label>
                ${locked ? `<span class="my-menu-locked">${esc(t('settings.my_menu.locked'))}</span>` : ''}
            </li>`;
    }

    function render() {
        const html = cardHtml();
        roots().forEach(el => { el.innerHTML = html; });
    }

    function cardHtml() {
        const items = offeredItems();
        const shownCount = items.filter(item => LOCKED.includes(item.key) || !isMenuHidden(item.key)).length;
        return `
            <div class="settings-card my-menu-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>☰</span> ${esc(t('settings.my_menu.title'))}
                        </h3>
                        <p>${esc(t('settings.my_menu.desc'))}</p>
                    </div>
                </div>
                <div class="my-menu-toolbar">
                    <span class="my-menu-count">${esc(t('settings.my_menu.count', { shown: shownCount, total: items.length }))}</span>
                    <button type="button" class="btn btn-sm" ${busy || hidden.length === 0 ? 'disabled' : ''}
                            data-on-click="Omnia.settings.myMenu.restoreAll">${esc(t('settings.my_menu.restore'))}</button>
                </div>
                <ul class="my-menu-list">${items.map(rowHtml).join('')}</ul>
                <p class="my-menu-note">${esc(t('settings.my_menu.settings_note'))}</p>
            </div>`;
    }

    async function save(next) {
        if (busy) return;
        busy = true;
        render();
        try {
            const data = await Omnia.api.put(API, { hidden: next });
            hidden = cleanList(data && data.hidden);
            redrawMenu();
            toast(t('settings.my_menu.saved'));
        } catch (e) {
            toast(t('settings.my_menu.save_error'), 'error');
        } finally {
            busy = false;
            render();
        }
    }

    function toggle(key, shown) {
        if (LOCKED.includes(key)) return Promise.resolve();
        const next = hidden.filter(k => k !== key);
        if (!shown) next.push(key);
        return save(next);
    }

    function restoreAll() {
        return save([]);
    }

    // Settings → My menu pane; filled by mount()
    function renderTab(ctx) {
        const active = ctx && ctx.activeTab === 'mymenu';
        return `<div id="settings-tab-mymenu" class="settings-tab-pane ${active ? 'active' : ''}">
                <div id="my-menu-root" class="my-menu-root"></div>
            </div>`;
    }

    async function mount() {
        if (!roots().length) return;
        render();
        // another browser may have changed the choice meanwhile
        await loadMenuPrefs();
        render();
    }

    // The same card in the shared dialog, opened from the user menu of the top bar: users whose
    // areas exclude Settings reach it there (the choice is personal, GET/PUT /api/auth/me/menu).
    function openModal() {
        const overlay = document.getElementById('modal-overlay');
        const content = document.getElementById('modal-content-area');
        if (!overlay || !content) return Promise.resolve();
        content.innerHTML = `
            <div class="my-menu-root"></div>
            <div class="my-menu-modal-actions">
                <button type="button" class="btn btn-primary" data-on-click="hideModalOverlay">${esc(t('close'))}</button>
            </div>`;
        overlay.style.display = 'flex';
        return mount();
    }

    Omnia.nav = Omnia.nav || {};
    Omnia.nav.isMenuHidden = isMenuHidden;
    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderSettingsMyMenuTab = renderTab;
    Omnia.settings.myMenu = { mount, openModal, toggle, restoreAll, load: loadMenuPrefs };

    if (typeof currentUser !== 'undefined' && currentUser) loadMenuPrefs();
})(window);
