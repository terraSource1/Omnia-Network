// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - after the first run, two experiences (session 4j), from
// GET /api/system/first-steps (backend/src/install_experience.rs):
//  - company: the "First steps" checklist on top of the home view (Structure Monitor), for the
//    Admin level, until every step is done or an administrator hides it;
//  - private use: the home view is "Your home network" (three steps) and the menu starts as the
//    simplified one the server answers (Home, Devices, Alerts, Settings; user_menu.rs): here only
//    their labels change, and "My menu" still offers every area to bring back. An administrator
//    can switch to company there.
// Each step's "done" is read by the server from the data, so a step done elsewhere counts too.
// Loaded by app.js after views/fleet_sectors.js and views/places_*.js: it wraps renderStructureMonitorView.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function (window) {
    'use strict';

    const API = '/api/system/first-steps';
    // literal keys (the unused-keys check reads them)
    const STEPS = {
        // the places and rooms first (the Structure Monitor, session 4p); the models beside them (V3-18)
        sites: { title: 'setup_home.step.sites', text: 'setup_home.step.sites_text', open: openPlaces,
            extra: { label: 'setup_home.step.sites_templates', open: openTemplates } },
        colleagues: { title: 'setup_home.step.colleagues', text: 'setup_home.step.colleagues_text', open: () => openSettings('users') },
        agents: { title: 'setup_home.step.agents', text: 'setup_home.step.agents_text', open: openConnect },
        first_scan: { title: 'setup_home.step.first_scan', text: 'setup_home.step.first_scan_text', open: () => open('scanner-lan', isPrivate() ? 'setup_home.menu.devices' : 'nav.menu.lan_scanner') },
        alerts: { title: 'setup_home.step.alerts', text: 'setup_home.step.alerts_text', open: () => openSettings('network') }
    };
    // `admin`: only an administrator can do it (connect a PC, set up alerts); the others are told so
    const HOME_STEPS = {
        first_scan: { title: 'setup_home.home.scan', text: 'setup_home.home.scan_text', button: 'setup_home.home.scan_button' },
        agents: { title: 'setup_home.home.agent', text: 'setup_home.home.agent_text', button: 'setup_home.start', admin: true },
        alerts: { title: 'setup_home.home.alerts', text: 'setup_home.home.alerts_text', button: 'setup_home.start', admin: true }
    };
    // the simplified menu's names
    const MENU_LABELS = {
        'monitor-struttura': 'setup_home.menu.home',
        'scanner-lan': 'setup_home.menu.devices',
        'dispositivi-non-autorizzati': 'setup_home.menu.alerts'
    };

    let info = null;
    let loading = null;

    const esc = value => escapeHTML(String(value === null || value === undefined ? '' : value));

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type || 'success');
    }

    // GET /api/system/first-steps once per page (again with `fresh`); null when it cannot be read
    function load(fresh) {
        if (!loading || fresh) {
            loading = Omnia.api.get(API, { orNull: true }).catch(() => null).then(data => {
                info = data && Array.isArray(data.steps) ? data : null;
                return info;
            });
        }
        return loading;
    }

    function isPrivate() {
        return !!(info && info.install_kind === 'private');
    }

    function open(view, titleKey) {
        if (typeof window.loadView === 'function') window.loadView(view, t(titleKey));
    }

    function openSettings(tab) {
        try { sessionStorage.setItem('omnia_settings_active_tab', tab); } catch (e) { /* the default tab opens */ }
        open('settings', 'setup_home.settings');
    }

    const isAdmin = () => typeof window.canDo === 'function' && window.canDo('admin');

    // the "Add a place" form of the Structure Monitor, which is the page the first steps sit on
    function openPlaces() {
        if (Omnia.places && Omnia.places.edit) Omnia.places.edit.startSite();
    }

    // the models of the places page: ready-made environments and sector templates
    function openTemplates() {
        if (Omnia.places && Omnia.places.view) Omnia.places.view.openModels();
        else if (typeof window.openVerticalPresetModal === 'function') window.openVerticalPresetModal();
    }

    // the Security endpoint page, scrolled to "Connect a PC or server" once it is drawn (V3-18)
    async function openConnect() {
        if (typeof window.loadView !== 'function') return;
        await window.loadView('endpoint', t('endpoint.nav'));
        for (let i = 0; i < 20; i += 1) {
            const title = document.getElementById('endpoint-connect-title');
            if (title) return title.scrollIntoView({ block: 'start', behavior: 'smooth' });
            await new Promise(resolve => setTimeout(resolve, 250));
        }
    }

    // ------------------------------------------------------------------ menu (private use)

    if (Omnia.nav && typeof Omnia.nav.menuItems === 'function') {
        const baseItems = Omnia.nav.menuItems;
        Omnia.nav.menuItems = function () {
            const items = baseItems.apply(this, arguments);
            if (!isPrivate() || !Array.isArray(info.menu)) return items;
            return items.map(item => {
                const label = MENU_LABELS[item.key];
                return label ? Object.assign({}, item, { label: t(label), title: t(label) }) : item;
            });
        };
    }

    // ------------------------------------------------------------------ company: first steps

    function stepRow(step, index) {
        const meta = STEPS[step.id];
        const mark = step.done ? '✓' : String(index + 1);
        const extra = meta.extra
            ? `<button type="button" class="btn btn-ghost btn-sm" data-setup-extra="${esc(step.id)}">${esc(t(meta.extra.label))}</button>` : '';
        const action = step.done
            ? `<span class="setup-home-done">${esc(t('setup_home.done'))}</span>`
            : `<button type="button" class="btn btn-sm" data-setup-step="${esc(step.id)}">${esc(t('setup_home.start'))}</button>`;
        return `<li class="setup-first-step${step.done ? ' is-done' : ''}">
                <span class="setup-first-step-num" aria-hidden="true">${esc(mark)}</span>
                <div class="setup-first-step-text"><strong>${esc(t(meta.title))}</strong><small>${esc(t(meta.text))}</small></div>
                ${extra}${action}
            </li>`;
    }

    function firstStepsHtml(data) {
        const steps = data.steps.filter(step => STEPS[step.id]);
        const done = steps.filter(step => step.done).length;
        return `<section class="setup-first-steps" aria-labelledby="setup-first-steps-title">
                <div class="setup-first-steps-head">
                    <div>
                        <h2 id="setup-first-steps-title">${esc(t('setup_home.first_steps.title'))}</h2>
                        <p>${esc(t('setup_home.first_steps.intro', { count: steps.length }))}</p>
                    </div>
                    <button type="button" class="btn btn-ghost btn-sm" id="setup-first-steps-hide">${esc(t('setup_home.first_steps.hide'))}</button>
                </div>
                <div class="setup-first-steps-progress">
                    <span>${esc(t('setup_home.first_steps.progress', { done, total: steps.length }))}</span>
                    <progress max="${steps.length}" value="${done}"></progress>
                </div>
                <ol class="setup-first-steps-list">${steps.map(stepRow).join('')}</ol>
            </section>`;
    }

    function wireSteps(root) {
        root.querySelectorAll('[data-setup-step]').forEach(button => {
            const meta = STEPS[button.dataset.setupStep];
            if (meta) button.addEventListener('click', () => meta.open());
        });
        root.querySelectorAll('[data-setup-extra]').forEach(button => {
            const meta = STEPS[button.dataset.setupExtra];
            if (meta && meta.extra) button.addEventListener('click', () => meta.extra.open());
        });
    }

    async function hideFirstSteps(section) {
        try {
            await Omnia.api.put(API, { hidden: true });
            section.remove();
            if (info) info.hidden = true;
            toast(t('setup_home.first_steps.hidden'));
        } catch (e) {
            toast(t('setup_home.save_error'), 'error');
        }
    }

    // On top of the Structure Monitor, for the Admin level, while a step is left and nobody hid it
    function mountFirstSteps(content, data) {
        const admin = isAdmin();
        const root = content && content.firstElementChild;
        if (!data || !admin || data.hidden || !root || data.steps.every(step => step.done)) return;
        // always right below the alert banners, which may arrive before or after (V3-19)
        const banners = root.querySelectorAll(':scope > .alert-channel-banner');
        const after = banners.length ? banners[banners.length - 1] : null;
        if (after) after.insertAdjacentHTML('afterend', firstStepsHtml(data));
        else root.insertAdjacentHTML('afterbegin', firstStepsHtml(data));
        const section = root.querySelector('.setup-first-steps');
        wireSteps(section);
        section.querySelector('#setup-first-steps-hide').addEventListener('click', () => hideFirstSteps(section));
    }

    // ------------------------------------------------------------------ private use: home network

    // the first step left is the page's main action
    function homeCard(step, index, steps) {
        const meta = HOME_STEPS[step.id];
        const main = steps.find(other => !other.done && (!HOME_STEPS[other.id].admin || isAdmin())) === step;
        const action = step.done
            ? `<span class="setup-home-done">${esc(t('setup_home.done'))}</span>`
            : meta.admin && !isAdmin() ? `<span class="setup-home-ask">${esc(t('setup_home.ask_admin'))}</span>`
            : `<button type="button" class="btn btn-sm${main ? ' btn-primary' : ''}" data-setup-step="${esc(step.id)}">${esc(t(meta.button))}</button>`;
        return `<div class="setup-home-step${step.done ? ' is-done' : ''}">
                <span class="setup-home-step-n">${esc(t('setup_home.home.step_n', { n: index + 1 }))}</span>
                <strong>${esc(t(meta.title))}</strong>
                <small>${esc(t(meta.text))}</small>
                <span class="setup-home-step-action">${action}</span>
            </div>`;
    }

    function switchHtml() {
        return `<div class="setup-home-switch">
                <p>${esc(t('setup_home.switch.question'))}
                    <button type="button" class="btn btn-ghost btn-sm" id="setup-home-switch-open">${esc(t('setup_home.switch.open'))}</button></p>
                <form id="setup-home-switch-form" class="setup-home-switch-form" hidden>
                    <label for="setup-home-org">${esc(t('setup_home.switch.org_label'))}</label>
                    <input type="text" id="setup-home-org" maxlength="120" autocomplete="off" required>
                    <small>${esc(t('setup_home.switch.org_hint'))}</small>
                    <p id="setup-home-switch-error" class="setup-home-error" role="alert" hidden></p>
                    <div class="setup-home-switch-actions">
                        <button type="button" class="btn btn-ghost" id="setup-home-switch-cancel">${esc(t('setup_home.switch.cancel'))}</button>
                        <button type="submit" class="btn btn-primary">${esc(t('setup_home.switch.confirm'))}</button>
                    </div>
                </form>
            </div>`;
    }

    const SWITCH_ERRORS = {
        organization_required: 'setup_home.switch.error_required',
        organization_invalid: 'setup_home.switch.error_invalid'
    };

    async function switchToCompany(form) {
        const error = form.querySelector('#setup-home-switch-error');
        const name = form.querySelector('#setup-home-org').value.trim();
        try {
            await Omnia.api.put('/api/system/install-kind', { install_kind: 'company', organization_name: name });
            toast(t('setup_home.switch.done'));
            // the full menu and the first steps come with the reload
            window.location.reload();
        } catch (e) {
            const key = SWITCH_ERRORS[e && e.code] || 'setup_home.save_error';
            error.textContent = t(key);
            error.hidden = false;
        }
    }

    function wireSwitch(root) {
        const openButton = root.querySelector('#setup-home-switch-open');
        const form = root.querySelector('#setup-home-switch-form');
        if (!openButton || !form) return;
        openButton.addEventListener('click', () => {
            form.hidden = false;
            openButton.hidden = true;
            form.querySelector('#setup-home-org').focus();
        });
        form.querySelector('#setup-home-switch-cancel').addEventListener('click', () => {
            form.hidden = true;
            openButton.hidden = false;
        });
        form.addEventListener('submit', event => {
            event.preventDefault();
            switchToCompany(form);
        });
    }

    function renderHomeNetwork(content, data) {
        const steps = data.steps.filter(step => HOME_STEPS[step.id]);
        content.innerHTML = `<div class="setup-home">
                <div class="setup-home-head">
                    <h1>${esc(t('setup_home.home.title'))}</h1>
                    <p>${esc(t('setup_home.home.intro', { count: steps.length }))}</p>
                </div>
                <div class="setup-home-steps">${steps.map(homeCard).join('')}</div>
                <div id="places-rooms-slot"></div>
                ${data.can_switch ? switchHtml() : ''}
            </div>`;
        const root = content.firstElementChild;
        // the rooms of the home (places_home.js): no place card, only rooms
        if (Omnia.places && Omnia.places.home) Omnia.places.home.mount(root.querySelector('#places-rooms-slot'));
        wireSteps(root);
        wireSwitch(root);
    }

    // ------------------------------------------------------------------ home view

    const baseRender = window.renderStructureMonitorView;

    async function renderHome(content) {
        // the view's refresh button may pass its click event
        const target = content && content.nodeType === 1 ? content : getAppContentArea();
        if (!target) return;
        try {
            const data = await load(true);
            // the first-run questions (existing security tools, outbound consent), once after the setup
            if (Omnia.neighbourWizard) Omnia.neighbourWizard.maybeOpen();
            if (data && data.install_kind === 'private') return renderHomeNetwork(target, data);
            if (typeof baseRender === 'function') await baseRender(target);
            mountFirstSteps(target, data);
        } catch (e) {
            // never a blank page (seen right after the switch to company): say so and offer a retry
            console.error('Home view failed', e);
            if (!target.firstElementChild) showRenderFailure(target);
        }
    }

    function showRenderFailure(target) {
        target.innerHTML = `<div class="setup-home"><p role="alert">${esc(t('setup_home.render_failed'))}</p>
                <button type="button" class="btn btn-sm" id="setup-home-retry">${esc(t('retry'))}</button></div>`;
        const retry = target.querySelector('#setup-home-retry');
        if (retry) retry.addEventListener('click', () => renderHome(target));
    }

    if (typeof baseRender === 'function') {
        window.renderStructureMonitorView = renderHome;
        window.renderMonitorStrutturaView = renderHome;
    }

    function addStylesheet() {
        if (document.getElementById('setup-home-css')) return;
        const link = document.createElement('link');
        link.id = 'setup-home-css';
        link.rel = 'stylesheet';
        link.href = 'css/setup_home.css?v=2';
        document.head.appendChild(link);
    }

    addStylesheet();
    // the simplified menu's labels as soon as the kind is known
    if (typeof currentUser !== 'undefined' && currentUser) {
        load().then(() => { if (isPrivate() && typeof window.renderSidebar === 'function') window.renderSidebar(); });
    }

    Omnia.setupHome = { load, renderHome, isPrivate };
})(window);
