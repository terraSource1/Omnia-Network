// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia IoT (session 15): Admin settings under the "Smart devices (IoT)" section.
// - Recognition: GET|PUT /api/iot/settings {iot_probes, iot_subnets: ["192.168.50.0/24", ...]}
//   (empty list = the "smart device in the office network" rule is off).
// - Advice per device: GET|PUT /api/iot/advice/settings {iot_advice_mode: off|immediate|daily,
//   iot_advice_min_severity: CRITICAL|HIGH|MEDIUM, full_details: {<channel>: bool}, channels: [...]}.
//   Telegram and webhook messages carry no device name, IP or MAC unless "full details" is on for
//   that channel: switching it on asks first, with the privacy warning. E-mail goes to the company's
//   own report recipients and has no such switch.
// Mounted only for Admins (iot_devices.js); the server refuses the routes to anyone else as well.
// Server values reach the page through esc() or `.value`, never as markup.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MODES = { off: 'iot.advice.mode.off', immediate: 'iot.advice.mode.immediate', daily: 'iot.advice.mode.daily' };
    const MIN_SEVERITY = ['CRITICAL', 'HIGH', 'MEDIUM'];
    const MAX_SUBNETS = 64;
    // channels whose messages leave the company: names, IPs and MACs only with "full details"
    const EMAIL = 'email';

    const state = { slot: null, probes: null, advice: null, busy: false, onChange: null, error: '' };

    const ui = () => Omnia.iot.ui;
    const L = () => Omnia.iot.labels;
    const esc = value => ui().esc(value);

    function validIpv4(text) {
        const parts = text.split('.');
        return parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255);
    }

    function validIpv6(text) {
        return /^[0-9a-f:]+$/i.test(text) && text.includes(':') && (text.match(/::/g) || []).length <= 1;
    }

    // "a.b.c.d/nn" or an IPv6 prefix "xx::/nn"; the server checks again and has the last word
    function validCidr(value) {
        const m = /^([^/\s]+)\/(\d{1,3})$/.exec(value);
        if (!m) return false;
        const bits = Number(m[2]);
        if (validIpv4(m[1])) return bits <= 32;
        return validIpv6(m[1]) && bits <= 128;
    }

    function parseSubnets(text) {
        return String(text || '').split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    }

    function channelIds() {
        const a = state.advice || {};
        const fromList = (Array.isArray(a.channels) ? a.channels : [])
            .map(c => (c && typeof c === 'object' ? c.id || c.name : c))
            .filter(c => typeof c === 'string' && c);
        const fromMap = a.full_details && typeof a.full_details === 'object' ? Object.keys(a.full_details) : [];
        return [...new Set([...fromList, ...fromMap])];
    }

    function probesCard() {
        const p = state.probes;
        if (!p) return '';
        const busy = state.busy ? 'disabled' : '';
        const subnets = (Array.isArray(p.iot_subnets) ? p.iot_subnets : []).join('\n');
        return `<section class="settings-card iot-settings" aria-labelledby="iot-settings-title">
            <h3 id="iot-settings-title">⚙️ ${esc(t('iot.settings.title'))}</h3>
            <label class="iot-check"><input type="checkbox" id="iot-probes" ${p.iot_probes ? 'checked' : ''} ${busy}> ${esc(t('iot.settings.probes'))}</label>
            <p class="vuln-muted">${esc(t('iot.settings.probes_help'))}</p>
            <label class="iot-field" for="iot-subnets">${esc(t('iot.settings.subnets'))}</label>
            <textarea id="iot-subnets" class="iot-subnets" rows="3" spellcheck="false" autocomplete="off" ${busy}>${esc(subnets)}</textarea>
            <p class="vuln-muted">${esc(t('iot.settings.subnets_help'))}</p>
            <p id="iot-settings-error" class="vuln-banner vuln-banner-warn" role="alert" ${state.error ? '' : 'hidden'}>${esc(state.error)}</p>
            <button type="button" class="btn" ${busy} data-on-click="Omnia.iot.settings.saveProbes">${esc(t('iot.settings.save'))}</button>
        </section>`;
    }

    function fullDetailsRows() {
        const full = (state.advice && state.advice.full_details) || {};
        const busy = state.busy ? 'disabled' : '';
        const channels = channelIds().filter(c => c !== EMAIL);
        if (!channels.length) return `<p class="vuln-muted">${esc(t('iot.advice.no_outside_channel'))}</p>`;
        return channels.map(c => `<label class="iot-check"><input type="checkbox" class="iot-full-details" data-channel="${esc(c)}" ${full[c] ? 'checked' : ''} ${busy}> ${esc(t('iot.advice.full_details_label', { channel: ui().label(L().CHANNEL, c) }))}</label>`).join('');
    }

    function adviceCard() {
        const a = state.advice;
        if (!a) return '';
        const busy = state.busy ? 'disabled' : '';
        const mode = Object.prototype.hasOwnProperty.call(MODES, a.iot_advice_mode) ? a.iot_advice_mode : 'immediate';
        const min = MIN_SEVERITY.includes(a.iot_advice_min_severity) ? a.iot_advice_min_severity : 'HIGH';
        const modes = Object.keys(MODES).map(m => `<option value="${esc(m)}" ${m === mode ? 'selected' : ''}>${esc(t(MODES[m]))}</option>`).join('');
        const severities = MIN_SEVERITY.map(s => `<option value="${esc(s)}" ${s === min ? 'selected' : ''}>${esc(ui().label(L().SEVERITY, s))}</option>`).join('');
        const channels = channelIds();
        const ready = channels.length
            ? t('iot.advice.channels_ready', { channels: channels.map(c => ui().label(L().CHANNEL, c)).join(', ') })
            : t('iot.advice.no_channel');
        return `<section class="settings-card iot-settings" aria-labelledby="iot-advice-title">
            <h3 id="iot-advice-title">✉️ ${esc(t('iot.advice.title'))}</h3>
            <p class="vuln-muted">${esc(t('iot.advice.help'))}</p>
            <div class="iot-settings-grid">
                <label class="iot-field"><span>${esc(t('iot.advice.mode'))}</span><select id="iot-advice-mode" ${busy}>${modes}</select></label>
                <label class="iot-field"><span>${esc(t('iot.advice.min_severity'))}</span><select id="iot-advice-min" ${busy}>${severities}</select></label>
            </div>
            <p class="vuln-muted">${esc(t('iot.advice.kev_always'))}</p>
            <p class="vuln-muted">${esc(ready)}</p>
            <h4>${esc(t('iot.advice.full_details_title'))}</h4>
            <p class="iot-privacy" role="note">🔒 ${esc(t('iot.advice.privacy_warning'))}</p>
            ${fullDetailsRows()}
            <button type="button" class="btn" ${busy} data-on-click="Omnia.iot.settings.saveAdvice">${esc(t('iot.settings.save'))}</button>
        </section>`;
    }

    function render() {
        if (!state.slot) return;
        if (!ui().isAdmin()) {
            state.slot.innerHTML = '';
            return;
        }
        state.slot.innerHTML = `<details class="iot-settings-wrap" open>
            <summary>${esc(t('iot.settings.section'))}</summary>
            ${probesCard()}
            ${adviceCard()}
        </details>`;
    }

    function field(selector) {
        return state.slot ? state.slot.querySelector(selector) : null;
    }

    // A refusal from the server: its translated message when it sent one, else a fixed text
    function refusalText(body, fallbackKey) {
        const b = body && typeof body === 'object' ? body : {};
        const text = typeof window.serverText === 'function' ? window.serverText(b.msg || b.detail_msg || null, '') : '';
        return text || t(fallbackKey);
    }

    async function saveProbes() {
        if (!ui().isAdmin() || state.busy) return;
        const probes = field('#iot-probes');
        const subnets = parseSubnets(field('#iot-subnets') ? field('#iot-subnets').value : '');
        const wrong = subnets.find(s => !validCidr(s));
        if (wrong !== undefined || subnets.length > MAX_SUBNETS) {
            state.error = wrong !== undefined ? t('iot.settings.subnet_invalid', { value: wrong }) : t('iot.settings.too_many_subnets', { max: MAX_SUBNETS });
            const box = field('#iot-settings-error');
            if (box) { box.textContent = state.error; box.hidden = false; }
            return;
        }
        const payload = { iot_probes: !!(probes && probes.checked), iot_subnets: subnets };
        state.busy = true;
        state.error = '';
        try {
            const res = await Omnia.api.put('/api/iot/settings', payload, { withStatus: true });
            if (res.ok) {
                state.probes = res.data && typeof res.data === 'object' && 'iot_probes' in res.data ? res.data : payload;
                ui().toast(t('iot.settings.saved'), 'success');
            } else if (res.status !== 403) {
                state.error = refusalText(res.data, 'iot.settings.save_error');
            }
        } catch (e) {
            console.debug('IoT settings not saved', e);
            state.error = t('iot.settings.save_error');
        }
        state.busy = false;
        render();
        if (!state.error && typeof state.onChange === 'function') state.onChange();
    }

    async function confirmFullDetails(channels) {
        if (!channels.length) return true;
        if (typeof window.showConfirmDialog !== 'function') return false;
        const names = channels.map(c => ui().label(L().CHANNEL, c)).join(', ');
        return !!(await window.showConfirmDialog({
            title: t('iot.advice.full_details_title'),
            message: t('iot.advice.full_details_confirm', { channels: names }),
            confirmText: t('iot.advice.full_details_yes'),
            cancelText: t('iot.advice.full_details_no'),
            variant: 'warning'
        }));
    }

    async function saveAdvice() {
        if (!ui().isAdmin() || state.busy || !state.advice) return;
        const before = state.advice.full_details || {};
        const fullDetails = {};
        (state.slot ? Array.from(state.slot.querySelectorAll('.iot-full-details')) : []).forEach(box => {
            const channel = box.getAttribute('data-channel');
            if (channel && channel !== EMAIL) fullDetails[channel] = !!box.checked;
        });
        const switchedOn = Object.keys(fullDetails).filter(c => fullDetails[c] && !before[c]);
        if (!(await confirmFullDetails(switchedOn))) {
            render();
            return;
        }
        const mode = field('#iot-advice-mode');
        const min = field('#iot-advice-min');
        const payload = {
            iot_advice_mode: mode && Object.prototype.hasOwnProperty.call(MODES, mode.value) ? mode.value : 'immediate',
            iot_advice_min_severity: min && MIN_SEVERITY.includes(min.value) ? min.value : 'HIGH',
            full_details: fullDetails
        };
        state.busy = true;
        render();
        try {
            const res = await Omnia.api.put('/api/iot/advice/settings', payload, { withStatus: true });
            if (res.ok) {
                state.advice = res.data && typeof res.data === 'object' && res.data.iot_advice_mode ? res.data : { ...state.advice, ...payload };
                ui().toast(t('iot.settings.saved'), 'success');
            } else if (res.status !== 403) {
                ui().toast(refusalText(res.data, 'iot.settings.save_error'), 'error');
            }
        } catch (e) {
            console.debug('Advice settings not saved', e);
            ui().toast(t('iot.settings.save_error'), 'error');
        }
        state.busy = false;
        render();
    }

    async function mount(slot, onChange) {
        state.slot = slot;
        state.onChange = onChange;
        state.error = '';
        state.probes = null;
        state.advice = null;
        if (!ui().isAdmin()) {
            render();
            return;
        }
        const [probes, advice] = await Promise.all([
            Omnia.api.get('/api/iot/settings', { orNull: true }).catch(() => null),
            Omnia.api.get('/api/iot/advice/settings', { orNull: true }).catch(() => null)
        ]);
        state.probes = probes;
        state.advice = advice;
        render();
    }

    Omnia.iot = Omnia.iot || {};
    Omnia.iot.settings = { mount, saveProbes, saveAdvice, validCidr };
})(window);
