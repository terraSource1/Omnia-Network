// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Settings: automation level per activity (Omnia Autopilot)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
// Everyone sees the levels; only Admin may change them (the server enforces it too).

(function(window) {
    'use strict';

    const ENDPOINT = '/api/automations';
    // Ordered from least to most autonomy; a level above an activity's max_level is not offered
    const LEVELS = ['off', 'suggest', 'confirm', 'auto'];

    // Fixed notes: activities that never run on their own, and the one that only suggests
    const ROW_NOTES = {
        device_quarantine: 'automation.note.never_auto',
        wake_on_lan: 'automation.note.never_auto',
        endpoint_response: 'automation.note.never_auto',
        network_config_change: 'automation.note.suggest_only'
    };

    let activities = [];
    const saving = new Set();

    function canEdit() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function rank(level) {
        const i = LEVELS.indexOf(level);
        return i < 0 ? 0 : i;
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function levelLabel(level) {
        return t(`automation.level.${level}`);
    }

    function activityName(id) {
        return t(`automation.activity.${id}.name`);
    }

    function activityDescription(id) {
        return t(`automation.activity.${id}.description`);
    }

    function groupTitle(group) {
        return t(`automation.group.${group}`);
    }

    function levelHelp(level) {
        return t(`automation.level_help.${level}`);
    }

    function renderLevelButton(activity, level) {
        const current = activity.level === level;
        const aboveMax = rank(level) > rank(activity.max_level);
        const blocked = aboveMax || !canEdit() || saving.has(activity.id);
        let tooltip = '';
        if (aboveMax) tooltip = t('automation.above_max', { level: levelLabel(LEVELS[rank(activity.max_level)]) });
        else if (!canEdit()) tooltip = t('automation.read_only');
        return `
            <button type="button" role="radio" class="automation-level automation-level-${level}${current ? ' is-current' : ''}${aboveMax ? ' is-unavailable' : ''}"
                aria-checked="${current ? 'true' : 'false'}" aria-disabled="${blocked ? 'true' : 'false'}"
                ${tooltip ? `title="${escapeHTML(tooltip)}"` : ''}
                data-on-click="setAutomationLevel" data-args="${escapeHTML(JSON.stringify([String(activity.id), level]))}">${escapeHTML(levelLabel(level))}</button>
        `;
    }

    function renderActivityRow(activity) {
        const id = String(activity.id);
        return `
            <div class="automation-row" id="automation-row-${escapeHTML(id)}">
                <div class="automation-row-text">
                    <strong>${escapeHTML(activityName(id))}</strong>
                    <span>${escapeHTML(activityDescription(id))}</span>
                    ${Object.prototype.hasOwnProperty.call(ROW_NOTES, id) ? `<span class="automation-row-note">${escapeHTML(t(ROW_NOTES[id]))}</span>` : ''}
                    ${id === 'nightly_scan' ? `<span class="automation-row-note">${escapeHTML(t('config.scan_moved'))}</span>
                        <button type="button" class="btn btn-ghost btn-sm" data-on-click="loadView" data-args="${escapeHTML(JSON.stringify(['scanner-lan', t('config.mod.scanner.name')]))}">${escapeHTML(t('config.open_scanner'))}</button>` : ''}
                    ${id === 'network_config_change' ? '<div id="network-check-hour-slot"></div>' : ''}
                    ${(id === 'morning_summary' || id === 'weekly_report') ? `<button type="button" class="btn btn-ghost btn-sm" data-on-click="loadView" data-args="${escapeHTML(JSON.stringify(['riepiloghi', t('digests.title')]))}">${t('digests.open_view')}</button>` : ''}
                </div>
                <div class="automation-levels" role="radiogroup" aria-label="${escapeHTML(t('automation.levels_label'))}">
                    ${LEVELS.map(level => renderLevelButton(activity, level)).join('')}
                </div>
            </div>
        `;
    }

    // Groups in the order the server lists the activities (catalogue order)
    function renderGroups() {
        const groups = [];
        activities.forEach(a => {
            let group = groups.find(g => g.id === a.group);
            if (!group) {
                group = { id: a.group, items: [] };
                groups.push(group);
            }
            group.items.push(a);
        });
        return groups.map(g => `
            <section class="automation-group">
                <h4>${escapeHTML(groupTitle(g.id))}</h4>
                ${g.items.map(renderActivityRow).join('')}
            </section>
        `).join('');
    }

    function renderList() {
        const list = document.getElementById('automations-list');
        if (list) list.innerHTML = renderGroups();
        if (window.OmniaNetworkCheck) window.OmniaNetworkCheck.render();
    }

    function showMessage(key) {
        const list = document.getElementById('automations-list');
        if (list) list.innerHTML = `<div class="automation-message">${escapeHTML(t(key))}</div>`;
    }

    Omnia.settings.renderSettingsAutomationsCard = function() {
        const logArgs = escapeHTML(JSON.stringify(['registro-azioni', t('automation.log_title')]));
        return `
            <div class="settings-card" id="automations-settings-card">
                <div class="settings-card-header">
                    <div>
                        <h3>
                            <span>🧭</span> ${t('automation.card_title')}
                        </h3>
                        <p>${t('automation.card_desc')}</p>
                    </div>
                    <button type="button" class="btn" data-on-click="loadView" data-args="${logArgs}">
                        ${t('automation.open_log')}
                    </button>
                </div>
                <div class="automation-intro">
                    <ul>${LEVELS.map(level => `<li><strong>${escapeHTML(levelLabel(level))}</strong> — ${escapeHTML(levelHelp(level))}</li>`).join('')}</ul>
                    <p class="automation-ai-note">🛡️ ${t('automation.ai_note')}</p>
                </div>
                ${canEdit() ? '' : `<div class="automation-readonly-note">🔒 ${t('automation.read_only')}</div>`}
                <div id="automations-list" aria-live="polite">
                    <div class="automation-message">${t('automation.loading')}</div>
                </div>
            </div>
        `;
    };

    Omnia.settings.loadAutomationsSetting = async function() {
        if (!document.getElementById('automations-settings-card')) return;
        try {
            const res = await Omnia.api.get(`${API_URL}${ENDPOINT}`, { withStatus: true });
            // 404: this server does not offer automations yet
            if (res.status === 404) return showMessage('automation.unavailable');
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = res.data;
            activities = Array.isArray(data && data.activities) ? data.activities : [];
            renderList();
            if (window.OmniaNetworkCheck) window.OmniaNetworkCheck.load();
        } catch (e) {
            console.debug('Error loading automations:', e);
            showMessage('automation.load_error');
        }
    };

    window.setAutomationLevel = async function(id, level) {
        const activity = activities.find(a => String(a.id) === id);
        if (!activity || activity.level === level || saving.has(id)) return;
        if (!canEdit() || rank(level) > rank(activity.max_level)) return;

        saving.add(id);
        renderList();
        try {
            const res = await Omnia.api.put(`${API_URL}${ENDPOINT}/${encodeURIComponent(id)}`, { level }, { withStatus: true });
            if (res.status === 400) {
                toast(t('automation.level_rejected'), 'error');
                return;
            }
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const saved = res.data;
            activities = activities.map(a => (String(a.id) === id ? { ...a, ...saved } : a));
            const shown = activities.find(a => String(a.id) === id).level;
            toast(t('automation.saved', { name: activityName(id), level: levelLabel(shown) }), 'success');
        } catch (e) {
            console.debug('Error saving automation level:', e);
            toast(t('automation.save_error'), 'error');
        } finally {
            saving.delete(id);
            renderList();
        }
    };

})(window);
