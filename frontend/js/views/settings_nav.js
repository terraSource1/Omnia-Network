// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Configurazione (session 4i): the page frame. A summary home with one tile per group, the search box
// "Cerca un'impostazione", the side menu with the six groups and their sections, the switch between
// groups (every group is drawn once and only shown or hidden, so a half-filled form in another group
// is kept) and the warning when the user leaves the page with unsaved changes.
//   Omnia.settings.nav.renderShell(groupsHtml)  the page; groupsHtml = {groupId: sections html}
//   Omnia.settings.nav.mount(root, start)        wires the page; start = {group, anchor} or null (home)
//   Omnia.settings.nav.open(group, anchor)       shows a group, scrolls to an element and marks it
// Unsaved changes: typing in a field of a section marks the section; its own save button clears it.
// Fields saved at once by their module (data-on-change) and filters do not count.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const esc = value => escapeHTML(String(value === null || value === undefined ? '' : value));
    const catalog = () => Omnia.settings.catalog;
    const SAVE_HINT = /save|salva|apply|store|submit|(^|\.)add(\s|$)/i;
    const state = { root: null, view: 'home', dirty: new Set(), hits: [], selected: 0 };

    // ------------------------------------------------------------------ markup

    function sideHtml() {
        const groups = catalog().groupIds().map(id => {
            const subs = catalog().sections(id).map(s =>
                `<li><button type="button" class="cfg-side-sub" data-on-click="Omnia.settings.nav.open" data-args="${esc(JSON.stringify([id, s.anchor]))}">${esc(t('config.sec.' + s.id + '.name'))}</button></li>`
            ).join('');
            return `<li class="cfg-side-group" data-cfg-side="${esc(id)}">
                    <button type="button" class="cfg-side-btn" data-cfg-go="${esc(id)}" aria-current="false"
                        data-on-click="Omnia.settings.nav.open" data-args="${esc(JSON.stringify([id]))}">
                        <span class="cfg-side-icon" aria-hidden="true">${catalog().group(id).icon}</span>${esc(t('config.group.' + id + '.name'))}</button>
                    <ul class="cfg-side-subs">${subs}</ul>
                </li>`;
        }).join('');
        return `<nav class="cfg-side" aria-label="${esc(t('config.nav.label'))}">
                <ul>
                    <li><button type="button" class="cfg-side-btn" data-cfg-go="home" aria-current="true"
                        data-on-click="Omnia.settings.nav.open" data-args='["home"]'>
                        <span class="cfg-side-icon" aria-hidden="true">📋</span>${esc(t('config.nav.home'))}</button></li>
                    ${groups}
                </ul>
            </nav>`;
    }

    function tileHtml(id) {
        const name = t('config.group.' + id + '.name');
        return `<button type="button" class="cfg-tile" data-cfg-tile="${esc(id)}" data-on-click="Omnia.settings.nav.open" data-args="${esc(JSON.stringify([id]))}">
                <span class="cfg-tile-title"><span class="cfg-tile-icon" aria-hidden="true">${catalog().group(id).icon}</span>${esc(name)}</span>
                <span class="cfg-tile-desc">${esc(t('config.group.' + id + '.desc'))}</span>
                <span class="cfg-tile-status" id="cfg-tile-status-${esc(id)}" aria-live="polite"><span class="cfg-st cfg-st-info">${esc(t('config.home.loading'))}</span></span>
                <span class="cfg-tile-go">${esc(t('config.home.open', { group: name }))} ›</span>
            </button>`;
    }

    function homeHtml() {
        return `<div class="cfg-pane cfg-home" data-cfg-pane="home">
                <p class="cfg-intro">${esc(t('config.home.intro'))}</p>
                <div class="cfg-attention" id="cfg-attention" role="status" hidden></div>
                <div class="cfg-tiles">${catalog().groupIds().map(tileHtml).join('')}</div>
            </div>`;
    }

    function groupHtml(id, body) {
        return `<div class="cfg-pane cfg-group" data-cfg-pane="${esc(id)}" hidden>
                <header class="cfg-group-head">
                    <div class="cfg-crumb"><button type="button" class="btn btn-ghost btn-sm" data-on-click="Omnia.settings.nav.open" data-args='["home"]'>${esc(t('config.title'))}</button> / ${esc(t('config.group.' + id + '.name'))}</div>
                    <h2>${catalog().group(id).icon} ${esc(t('config.group.' + id + '.name'))}</h2>
                    <p>${esc(t('config.group.' + id + '.desc'))}</p>
                </header>
                ${body || ''}
            </div>`;
    }

    // a section: its name, one explanation line, then the existing cards
    function section(id, body) {
        if (!body) return '';
        return `<section class="cfg-section" data-cfg-section="${esc(id)}" aria-labelledby="cfg-sec-title-${esc(id)}">
                <div class="cfg-section-head">
                    <h3 id="cfg-sec-title-${esc(id)}">${esc(t('config.sec.' + id + '.name'))}</h3>
                    <p>${esc(t('config.sec.' + id + '.desc'))}</p>
                </div>
                ${body}
            </section>`;
    }

    function renderShell(groupsHtml) {
        const groups = catalog().groupIds().map(id => groupHtml(id, groupsHtml[id])).join('');
        return `
            <div class="settings-container cfg-shell">
                <div class="cfg-head">
                    <div class="cfg-head-text">
                        <h1>⚙️ ${esc(t('config.title'))}</h1>
                        <p>${esc(t('config.subtitle'))}</p>
                    </div>
                    <div class="cfg-search" role="search">
                        <input type="text" id="cfg-search" class="cfg-search-input" autocomplete="off" spellcheck="false"
                            placeholder="${esc(t('config.search.placeholder'))}" aria-label="${esc(t('config.search.placeholder'))}"
                            role="combobox" aria-expanded="false" aria-controls="cfg-search-results" aria-autocomplete="list"
                            data-on-input="Omnia.settings.nav.search" data-args='["$value"]'
                            data-on-keydown="Omnia.settings.nav.searchKey" data-args-keydown='["$event"]'>
                        <div id="cfg-search-results" class="cfg-search-results" role="listbox" hidden></div>
                    </div>
                </div>
                <div class="cfg-layout">
                    ${sideHtml()}
                    <div class="cfg-main">
                        ${homeHtml()}
                        ${groups}
                    </div>
                </div>
            </div>`;
    }

    // ------------------------------------------------------------------ navigation

    function panes() {
        return state.root ? Array.from(state.root.querySelectorAll('[data-cfg-pane]')) : [];
    }

    function show(view) {
        state.view = view;
        panes().forEach(p => { p.hidden = p.getAttribute('data-cfg-pane') !== view; });
        if (!state.root) return;
        state.root.querySelectorAll('[data-cfg-go]').forEach(b => {
            b.setAttribute('aria-current', b.getAttribute('data-cfg-go') === view ? 'true' : 'false');
        });
        state.root.querySelectorAll('[data-cfg-side]').forEach(li => {
            li.classList.toggle('is-open', li.getAttribute('data-cfg-side') === view);
        });
    }

    function flash(el) {
        el.classList.remove('cfg-flash');
        void el.offsetWidth;
        el.classList.add('cfg-flash');
        if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'start', behavior: 'smooth' });
    }

    // Shows a group (or the home), then scrolls to `anchor` and marks it for a moment
    function open(view, anchor) {
        const known = view === 'home' || catalog().groupIds().includes(view);
        show(known ? view : 'home');
        const target = anchor && document.getElementById(anchor);
        if (target && state.root && state.root.contains(target)) flash(target);
        else if (state.root && typeof state.root.scrollIntoView === 'function') state.root.scrollIntoView({ block: 'start' });
    }

    // ------------------------------------------------------------------ search

    function results() {
        return document.getElementById('cfg-search-results');
    }

    function closeResults() {
        const box = results();
        const input = document.getElementById('cfg-search');
        if (box) box.hidden = true;
        if (input) input.setAttribute('aria-expanded', 'false');
    }

    // the start of a word of `text` that a query word matches, marked (positions line up: NFD plus
    // dropping the accents keeps one character per letter of these texts)
    function mark(text, query) {
        const words = catalog().wordsOf(query);
        const plain = catalog().normalize(text);
        for (const word of words) {
            const m = new RegExp('(^|[^a-z0-9])' + word.replace(/[^a-z0-9]/g, '')).exec(plain);
            if (!m || !word) continue;
            const at = m.index + m[1].length;
            return esc(text.slice(0, at)) + '<mark>' + esc(text.slice(at, at + word.length)) + '</mark>' + esc(text.slice(at + word.length));
        }
        return esc(text);
    }

    function search(query) {
        const box = results();
        const input = document.getElementById('cfg-search');
        if (!box) return;
        const q = String(query || '').trim();
        if (!q) return closeResults();
        state.hits = catalog().search(q, 12);
        state.selected = 0;
        box.innerHTML = state.hits.length
            ? state.hits.map((e, i) => `
                <button type="button" role="option" id="cfg-hit-${i}" class="cfg-hit${i === 0 ? ' is-selected' : ''}" aria-selected="${i === 0}"
                    data-on-click="Omnia.settings.nav.pick" data-args="${esc(JSON.stringify([i]))}">
                    <span class="cfg-hit-name">${mark(e.name, q)}</span>
                    <span class="cfg-hit-where">${esc(e.where)} — ${esc(e.desc)}</span>
                </button>`).join('')
            : `<div class="cfg-hit-none">${esc(t('config.search.none', { query: q }))}</div>`;
        box.hidden = false;
        if (input) {
            input.setAttribute('aria-expanded', 'true');
            if (state.hits.length) input.setAttribute('aria-activedescendant', 'cfg-hit-0');
            else input.removeAttribute('aria-activedescendant');
        }
    }

    function pick(index) {
        const hit = state.hits[Number(index)];
        if (!hit) return;
        const input = document.getElementById('cfg-search');
        if (input) input.value = '';
        closeResults();
        open(hit.group, hit.anchor);
    }

    function searchKey(event) {
        const box = results();
        if (!box || box.hidden) return;
        const buttons = Array.from(box.querySelectorAll('.cfg-hit'));
        if (event.key === 'Escape') { closeResults(); return; }
        if (event.key === 'Enter') { event.preventDefault(); pick(state.selected); return; }
        if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
        event.preventDefault();
        if (!buttons.length) return;
        state.selected = (state.selected + (event.key === 'ArrowDown' ? 1 : buttons.length - 1)) % buttons.length;
        buttons.forEach((b, i) => {
            b.classList.toggle('is-selected', i === state.selected);
            b.setAttribute('aria-selected', String(i === state.selected));
        });
        const input = document.getElementById('cfg-search');
        if (input) input.setAttribute('aria-activedescendant', 'cfg-hit-' + state.selected);
    }

    // ------------------------------------------------------------------ unsaved changes

    // a typed value counts; a switch or list saved at once by its module (data-on-change) and the
    // search and filter boxes do not
    function countsAsEdit(el) {
        if (!el || !el.closest || !el.closest('[data-cfg-section]')) return false;
        if (el.id === 'cfg-search' || el.hasAttribute('data-on-change') || el.hasAttribute('data-cfg-no-dirty')) return false;
        if (/search|filter/i.test((el.id || '') + ' ' + (el.getAttribute('data-on-input') || ''))) return false;
        const tag = (el.tagName || '').toLowerCase();
        return tag === 'input' || tag === 'textarea' || tag === 'select';
    }

    function sectionOf(el) {
        const s = el && el.closest ? el.closest('[data-cfg-section]') : null;
        return s ? s.getAttribute('data-cfg-section') : null;
    }

    function setDirty(id, on) {
        if (!id) return;
        if (on) state.dirty.add(id); else state.dirty.delete(id);
        const el = state.root && state.root.querySelector(`[data-cfg-section="${id}"]`);
        if (el) el.classList.toggle('cfg-dirty', !!on);
    }

    function onEdit(event) {
        if (event.isTrusted === false || !countsAsEdit(event.target)) return;
        setDirty(sectionOf(event.target), true);
    }

    // a save button of the section (by its handler, id, form submit or as the primary one) clears it
    function onClick(event) {
        const button = event.target && event.target.closest ? event.target.closest('button, input[type="submit"]') : null;
        if (!button) return;
        const id = sectionOf(button);
        if (!id || !state.dirty.has(id)) return;
        const hint = [button.getAttribute('data-on-click'), button.id, button.getAttribute('type') === 'submit' ? 'submit' : ''].join(' ');
        if (SAVE_HINT.test(hint) || button.classList.contains('btn-primary') || button.classList.contains('primary')) setDirty(id, false);
    }

    function hasUnsaved() {
        return !!(state.root && state.root.isConnected && state.dirty.size);
    }

    // asked by the router before another page opens (router.js): true = go on
    async function confirmLeave() {
        if (!hasUnsaved()) return true;
        // the sections by name; leaving is the red, destructive choice and "Resta qui" the safe one
        const names = Array.from(state.dirty).map(id => t('config.sec.' + id + '.name')).join(', ');
        const ok = await window.showConfirmDialog({
            title: t('config.unsaved.title'),
            message: t('config.unsaved.message', { sections: names }),
            confirmText: t('config.unsaved.leave'),
            cancelText: t('config.unsaved.stay'),
            variant: 'danger'
        });
        if (ok) state.dirty.clear();
        return !!ok;
    }

    let unloadWired = false;
    function wireUnload() {
        if (unloadWired || typeof window.addEventListener !== 'function') return;
        unloadWired = true;
        window.addEventListener('beforeunload', event => {
            if (!hasUnsaved()) return;
            event.preventDefault();
            event.returnValue = '';
        });
    }

    function mount(root, start) {
        state.root = root;
        state.dirty = new Set();
        state.hits = [];
        if (!root || typeof root.addEventListener !== 'function') return;
        root.addEventListener('input', onEdit);
        root.addEventListener('change', onEdit);
        root.addEventListener('click', onClick);
        root.addEventListener('focusout', event => {
            if (event.target && event.target.id === 'cfg-search') setTimeout(closeResults, 150);
        });
        Omnia.nav = Omnia.nav || {};
        Omnia.nav.hasUnsavedChanges = hasUnsaved;
        Omnia.nav.confirmLeave = confirmLeave;
        wireUnload();
        if (start && start.group) open(start.group, start.anchor);
        else show('home');
    }

    Omnia.settings = Omnia.settings || {};
    Omnia.settings.nav = {
        renderShell, section, mount, open, search, searchKey, pick, confirmLeave, hasUnsaved,
        setDirty, current: () => state.view
    };
})(window);
