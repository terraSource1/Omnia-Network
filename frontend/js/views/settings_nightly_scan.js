// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: Settings → Automations → hour of a daily activity. Two instances:
//   nightly scan  (nightly_scan):          /api/automations/nightly-scan,  #nightly-scan-hour-slot,  window.OmniaNightlyScan
//   network check (network_config_change): /api/automations/network-check, #network-check-hour-slot, window.OmniaNetworkCheck
// GET (everyone) → {"hour": n}; PUT {"hour": n} (Admin only, the server enforces it too and answers
// 400 outside 0..23). settings_automations.js puts the slot in the activity row; render() runs again
// after every list redraw.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    'use strict';

    const HOURS = Array.from({ length: 24 }, (_, i) => i);

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function isValidHour(value) {
        return Number.isInteger(value) && value >= 0 && value <= 23;
    }

    function hourLabel(hour) {
        return String(hour).padStart(2, '0') + ':00';
    }

    // endpoint, element id prefix (-slot/-select/-help), global name and locale namespace (keys: help, hour_label,
    // load_error, rejected, save_error, saved, unavailable)
    function createHourSetting(cfg) {
        const ENDPOINT = cfg.endpoint;
        const NS = cfg.ns;
        const state = {
            hour: null,
            status: 'loading', // loading | ok | error | unavailable
            saving: false
        };

        function renderBody() {
            if (state.status === 'loading') return `<span class="nightly-scan-hour-state">${t('loading')}</span>`;
            if (state.status === 'unavailable') return `<span class="nightly-scan-hour-state">${t(NS + '.unavailable')}</span>`;
            if (state.status === 'error') return `<span class="nightly-scan-hour-state">${t(NS + '.load_error')}</span>`;
            const disabled = !isAdmin() || state.saving ? 'disabled' : '';
            const options = HOURS.map(h =>
                `<option value="${h}" ${h === state.hour ? 'selected' : ''}>${hourLabel(h)}</option>`
            ).join('');
            return `<select id="${escapeHTML(cfg.id)}-select" ${disabled} aria-describedby="${escapeHTML(cfg.id)}-help"
                    data-on-change="${escapeHTML(cfg.global)}.save" data-args='["$value"]'>${options}</select>
                <span id="${escapeHTML(cfg.id)}-help" class="nightly-scan-hour-state">${isAdmin() ? t(NS + '.help') : t('automation.read_only')}</span>`;
        }

        function render() {
            const slot = document.getElementById(cfg.id + '-slot');
            if (!slot) return;
            slot.innerHTML = `
                <label class="nightly-scan-hour">
                    <span>${t(NS + '.hour_label')}</span>
                    ${renderBody()}
                </label>`;
        }

        async function load() {
            state.status = 'loading';
            render();
            try {
                const res = await Omnia.api.get(ENDPOINT, { withStatus: true });
                // 404: this server does not offer this hour yet
                if (res.status === 404) {
                    state.status = 'unavailable';
                } else if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                } else {
                    const body = res.data;
                    const hour = Number(body && body.hour);
                    if (!isValidHour(hour)) throw new Error('bad hour');
                    state.hour = hour;
                    state.status = 'ok';
                }
            } catch (e) {
                console.debug(cfg.global + ': loading failed', e);
                state.status = 'error';
            }
            render();
        }

        async function save(value) {
            const hour = Number(value);
            if (!isAdmin() || state.saving || !isValidHour(hour) || hour === state.hour) return;
            state.saving = true;
            render();
            try {
                const res = await Omnia.api.put(ENDPOINT, { hour }, { withStatus: true });
                if (res.status === 400) {
                    toast(t(NS + '.rejected'), 'error');
                } else if (res.ok) {
                    const body = res.data;
                    const saved = Number(body && body.hour);
                    state.hour = isValidHour(saved) ? saved : hour;
                    toast(t(NS + '.saved', { hour: hourLabel(state.hour) }), 'success');
                } else if (res.status !== 403) {
                    // 403 is already explained by Omnia.api (api_client.js)
                    throw new Error('HTTP ' + res.status);
                }
            } catch (e) {
                console.debug(cfg.global + ': saving failed', e);
                toast(t(NS + '.save_error'), 'error');
            }
            state.saving = false;
            render();
        }

        return { load, save, render };
    }

    window.OmniaNightlyScan = createHourSetting({ endpoint: '/api/automations/nightly-scan', id: 'nightly-scan-hour', global: 'OmniaNightlyScan', ns: 'nightly_scan' });
    window.OmniaNetworkCheck = createHourSetting({ endpoint: '/api/automations/network-check', id: 'network-check-hour', global: 'OmniaNetworkCheck', ns: 'autopilot_s6.network_check' });
})();
