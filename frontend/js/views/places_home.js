// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia places and rooms, session 4p: the rooms of a private installation ("Your home network"). The
// person sees rooms only: no place card, no "Add place", no departments. Underneath, the rooms live in
// one place named "Casa" that is created on the FIRST "+ Room" a person saves, never when the page
// loads (a place changes what Local users see, so it only appears on a user action).
//   GET  /api/structure/tree, GET /api/structure/sites/:id/devices   as places_view.js
//   POST /api/structure/sites {name, legacy_location: ''}  (Admin; only when no place exists yet)
//   POST /api/structure/sites/:id/zones {name, label}
// Room menu, forms of editing and the "No room" list are the ones of places_edit.js / places_assign.js.
// setup_home.js calls Omnia.places.home.mount(slotElement). Names and devices: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    Omnia.places = Omnia.places || {};

    const DEVICE_NAMES_SHOWN = 4;
    const state = { tree: null, devices: {}, adding: false, busy: false, error: false, root: null };

    const u = () => Omnia.places.util;
    const esc = value => u().esc(value);
    const homeSite = () => ((state.tree && state.tree.sites) || [])[0] || null;
    const slot = id => (state.root && state.root.querySelector ? state.root.querySelector(`#${id}`) : null);

    function roomCard(site, room) {
        const edit = Omnia.places.edit;
        const names = (((state.devices[site.id] || {})[room.id]) || []).map(d => String(d.name || ''));
        const total = Number(room.counts && room.counts.total) || 0;
        const text = total === 0
            ? t('places.home.empty_room')
            : `${names.slice(0, DEVICE_NAMES_SHOWN).join(', ')}${names.length > DEVICE_NAMES_SHOWN ? '…' : ''}`;
        const known = ['ok', 'warning', 'critical', 'empty'].includes(room.status) ? room.status : 'unknown';
        return `<article class="places-home-room places-status-${known}">
                <header class="places-room-head"><h3 class="places-room-name">${esc(room.name)}</h3>
                    <span class="places-status places-status-${known}">${esc(u().statusText(known))}</span>
                    ${u().canManage() && edit ? edit.roomMenu(room) : ''}</header>
                <p class="places-hint">${esc(text)}</p>
                ${edit ? edit.roomForm(room) : ''}
            </article>`;
    }

    function addForm() {
        return `<section class="places-form" aria-labelledby="places-home-form-title">
                <h3 id="places-home-form-title">${esc(t('places.home.new_room'))}</h3>
                <label class="places-field"><span>${esc(t('places.form.name'))}</span>
                    <input type="text" id="places-home-name" maxlength="80" autocomplete="off" spellcheck="false" required></label>
                <details class="places-form-more"><summary>${esc(t('places.form.more'))}</summary>
                    <label class="places-field"><span>${esc(t('places.form.label'))}</span>
                        <input type="text" id="places-home-label" maxlength="80" autocomplete="off" spellcheck="false"></label>
                </details>
                <div class="places-form-actions">
                    <button type="button" class="panel-btn" data-on-click="Omnia.places.home.cancel">${esc(t('places.form.cancel'))}</button>
                    <button type="button" class="panel-btn primary" data-on-click="Omnia.places.home.save" ${state.busy ? 'disabled' : ''}>${esc(t('places.form.save'))}</button>
                </div>
            </section>`;
    }

    function html() {
        if (state.error) return `<p class="places-error" role="alert">${esc(t('places.load_error'))}</p>`;
        if (!state.tree) return `<p class="places-hint">${esc(t('loading'))}</p>`;
        const site = homeSite();
        const rooms = site ? site.zones || [] : [];
        const n = Number(state.tree.unassigned && state.tree.unassigned.total) || 0;
        const banner = n ? `<div class="places-banner" role="status"><span>${esc(t('places.banner.text', { n }))}</span>
                ${u().canManage() ? `<button type="button" class="panel-btn primary" data-on-click="Omnia.places.assign.open">${esc(t('places.banner.give'))}</button>` : ''}</div>` : '';
        const assign = Omnia.places.assign ? Omnia.places.assign.panel() : '';
        const add = state.adding ? addForm()
            : u().canManage() ? `<button type="button" class="places-add" data-on-click="Omnia.places.home.start">+ ${esc(t('places.action.add_room'))}</button>` : '';
        return `<section class="places-home" aria-labelledby="places-home-title">
                <h2 id="places-home-title">${esc(t('places.home.title'))}</h2>
                ${banner}${assign}
                ${rooms.length ? '' : `<p class="places-hint">${esc(t('places.home.none'))}</p>`}
                <div class="places-home-rooms">${rooms.map(r => roomCard(site, r)).join('')}</div>
                ${add}
            </section>`;
    }

    function refresh() {
        const target = slot('places-home-slot');
        if (target) target.innerHTML = html();
    }

    async function reload() {
        try {
            const res = await Omnia.api.get('/api/structure/tree', { withStatus: true });
            state.tree = res.ok ? res.data : null;
            state.error = !res.ok;
            state.devices = {};
            const site = homeSite();
            if (site) {
                const dev = await Omnia.api.get(`/api/structure/sites/${encodeURIComponent(site.id)}/devices`, { withStatus: true });
                if (dev.ok) state.devices[site.id] = (dev.data && dev.data.zones) || {};
            }
        } catch (e) {
            console.debug('Rooms not loaded', e);
            state.error = true;
        }
        refresh();
    }

    function start() {
        if (!u().canManage()) return;
        state.adding = true;
        refresh();
        const input = document.getElementById('places-home-name');
        if (input && typeof input.focus === 'function') input.focus();
    }

    function cancel() {
        state.adding = false;
        refresh();
    }

    // The place "Casa" is made here, by the first room a person saves, and only then.
    async function ensureSite() {
        const existing = homeSite();
        if (existing) return Number(existing.id);
        const res = await Omnia.api.post('/api/structure/sites', { name: t('places.home.site_name'), legacy_location: '' }, { withStatus: true });
        if (!res.ok) {
            u().refused(res);
            return 0;
        }
        return Number(res.data && res.data.id) || 0;
    }

    async function save() {
        if (state.busy || !u().canManage()) return;
        const field = id => String((document.getElementById(id) || {}).value || '').trim();
        const name = field('places-home-name');
        if (!name) {
            u().toast(u().errorText('name_required'), 'error');
            return;
        }
        state.busy = true;
        try {
            const siteId = await ensureSite();
            if (!siteId) return;
            const res = await Omnia.api.post(`/api/structure/sites/${encodeURIComponent(siteId)}/zones`, { name, label: field('places-home-label') }, { withStatus: true });
            if (!res.ok) {
                u().refused(res);
                return;
            }
            state.adding = false;
            u().toast(t('places.form.created'), 'success');
            await reload();
        } catch (e) {
            console.debug('Room not saved', e);
            u().toast(t('places.error.generic'), 'error');
        } finally {
            state.busy = false;
            refresh();
        }
    }

    // Draws the rooms into `root` (a container of the home view) and loads them.
    async function mount(root) {
        if (!root) return;
        state.root = root;
        state.adding = false;
        if (Omnia.places.edit) Omnia.places.edit.reset();
        if (Omnia.places.assign) Omnia.places.assign.reset();
        root.innerHTML = '<div id="places-home-slot"></div>';
        Omnia.places.active = { reload, refresh };
        Omnia.places.treeOf = () => state.tree;
        refresh();
        await reload();
    }

    Omnia.places.home = { mount, html, start, cancel, save, reload, state };
})(window);
