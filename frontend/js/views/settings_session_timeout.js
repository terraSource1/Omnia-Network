// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings: idle session expiry (admin only)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/settings/session-timeout';
    const MIN_MINUTES = 5;
    const MAX_MINUTES = 1440;
    // 0 = never expire (the server default)
    const PRESETS = [
        { minutes: 0, key: 'preset_never' },
        { minutes: 15, key: 'preset_15m' },
        { minutes: 30, key: 'preset_30m' },
        { minutes: 60, key: 'preset_1h' },
        { minutes: 240, key: 'preset_4h' },
        { minutes: 480, key: 'preset_8h' }
    ];

    function notify(params) {
        if (typeof window.showSystemNotification === 'function') window.showSystemNotification(params);
        else window.showAlertDialog({ message: params.errorMessage || params.desc });
    }

    function notifyError(key) {
        notify({ isError: true, title: t('settings.session_timeout.card_title'), errorMessage: t(`settings.session_timeout.${key}`) });
    }

    function isValidMinutes(n) {
        return n === 0 || (Number.isInteger(n) && n >= MIN_MINUTES && n <= MAX_MINUTES);
    }

    function setControlsDisabled(disabled) {
        ['session-timeout-preset', 'session-timeout-custom', 'session-timeout-save'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.disabled = disabled;
        });
    }

    function showUnavailable() {
        setControlsDisabled(true);
        const note = document.getElementById('session-timeout-note');
        if (note) note.hidden = false;
    }

    // Selects the matching preset, or "custom" with the value in the minutes field
    function applyMinutes(minutes) {
        const select = document.getElementById('session-timeout-preset');
        const custom = document.getElementById('session-timeout-custom');
        if (!select || !custom) return;
        const preset = PRESETS.find(p => p.minutes === minutes);
        select.value = preset ? String(minutes) : 'custom';
        custom.value = minutes > 0 ? String(minutes) : '';
        custom.disabled = !!preset;
    }

    Omnia.settings.renderSettingsSessionTimeoutCard = function() {
        const options = PRESETS.map(p => `<option value="${p.minutes}">${t(`settings.session_timeout.${p.key}`)}</option>`).join('');
        return `
            <div class="settings-card" id="session-timeout-settings-card">
                <div class="settings-card-header">
                    <div>
                        <h3>
                            <span>⏱️</span> ${t('settings.session_timeout.card_title')}
                        </h3>
                        <p>${t('settings.session_timeout.card_desc')}</p>
                    </div>
                </div>
                <div class="us-d-flex us-gap-12px us-fwr-wrap us-ai-flex-end us-bg-bg-slate-50 us-b-1px-solid-ln-slate-200 us-r-10px us-p-14px">
                    <div class="us-f-1 us-minw-200px">
                        <label for="session-timeout-preset" class="us-fs-0_8rem us-fw-bold us-c-fg-slate-500 us-tt-uppercase">${t('settings.session_timeout.duration_label')}</label>
                        <select id="session-timeout-preset" data-on-change="onSessionTimeoutPresetChange" data-args='["$value"]' disabled class="us-w-100pc us-mt-6px us-p-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-fw-600 us-c-fg-slate-800">
                            ${options}
                            <option value="custom">${t('settings.session_timeout.preset_custom')}</option>
                        </select>
                    </div>
                    <div class="us-f-1 us-minw-200px">
                        <label for="session-timeout-custom" class="us-fs-0_8rem us-fw-bold us-c-fg-slate-500 us-tt-uppercase">${t('settings.session_timeout.custom_label', { min: MIN_MINUTES, max: MAX_MINUTES })}</label>
                        <input type="number" id="session-timeout-custom" min="${MIN_MINUTES}" max="${MAX_MINUTES}" step="1" disabled class="us-w-100pc us-mt-6px us-p-10px us-bg-bg-white us-b-1px-solid-ln-slate-300 us-r-8px us-fw-600 us-c-fg-slate-800">
                    </div>
                    <button type="button" id="session-timeout-save" class="btn btn-primary" data-on-click="saveSessionTimeoutSetting" disabled>
                        💾 ${t('settings.session_timeout.save')}
                    </button>
                </div>
                <small class="us-c-fg-slate-500 us-fs-0_75rem us-d-block us-mt-8px">${t('settings.session_timeout.hint_never')}</small>
                <div id="session-timeout-note" hidden class="us-mt-10px us-p-10px-12px us-bg-bg-amber-100 us-b-1px-solid-ln-amber-200 us-r-8px us-c-fg-amber-800 us-fs-0_82rem">
                    ${t('settings.session_timeout.unavailable')}
                </div>
            </div>
        `;
    };

    window.onSessionTimeoutPresetChange = function(value) {
        const custom = document.getElementById('session-timeout-custom');
        if (!custom) return;
        if (value === 'custom') {
            custom.disabled = false;
            custom.focus();
        } else {
            custom.disabled = true;
            custom.value = Number(value) > 0 ? value : '';
        }
    };

    Omnia.settings.loadSessionTimeoutSetting = async function() {
        if (!document.getElementById('session-timeout-settings-card')) return;
        try {
            const res = await Omnia.api.get(`${API_URL}${ENDPOINT}`, { withStatus: true });
            // 404: this server does not offer the setting yet
            if (res.status === 404) return showUnavailable();
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = res.data;
            const minutes = Number(data && data.idle_minutes);
            setControlsDisabled(false);
            applyMinutes(isValidMinutes(minutes) ? minutes : 0);
        } catch (e) {
            console.debug('Error loading session timeout:', e);
            notifyError('load_error');
        }
    };

    window.saveSessionTimeoutSetting = async function() {
        const select = document.getElementById('session-timeout-preset');
        const custom = document.getElementById('session-timeout-custom');
        if (!select || !custom) return;
        const minutes = select.value === 'custom' ? Number(custom.value) : Number(select.value);
        if (!isValidMinutes(minutes)) return notifyError('invalid_minutes');

        try {
            const res = await Omnia.api.put(`${API_URL}${ENDPOINT}`, { idle_minutes: minutes }, { withStatus: true });
            if (res.status === 404) return showUnavailable();
            if (res.status === 422) return notifyError('invalid_minutes');
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = res.data;
            const saved = Number(data && data.idle_minutes);
            const shown = isValidMinutes(saved) ? saved : minutes;
            applyMinutes(shown);
            notify({
                title: t('settings.session_timeout.saved_title'),
                desc: shown > 0 ? t('settings.session_timeout.saved_minutes', { minutes: shown }) : t('settings.session_timeout.saved_never')
            });
        } catch (e) {
            console.debug('Error saving session timeout:', e);
            notifyError('save_error');
        }
    };

})(window);
