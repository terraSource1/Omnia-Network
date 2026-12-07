// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Centro minacce: news sources page (session 11, Admin).
// GET /api/threat-news/sources lists every source with its licence text; an Admin switches a
// source on or off (PUT /api/threat-news/sources/:id {enabled}) and asks for a download now
// (POST /api/threat-news/refresh). Only CISA is on out of the box; every other source is opt-in.
// The server enforces the Admin level too; non-admins see the list read-only. Admins also get
// the summary settings card of part C (window.OmniaThreatNewsAlerts.mount).
// Licence texts and names come from the server's registry: escaped all the same.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const state = { slot: null, sources: [], busy: false, open: false, onChange: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function stateCell(src) {
        const note = src.note ? `<p class="tn-muted">${esc(src.note)}</p>` : '';
        return stateText(src) + note;
    }

    function stateText(src) {
        const views = Omnia.threatNews.view;
        if (src.last_error) {
            return `<span class="tn-src-error">${esc(t('threatnews.sources.error'))}</span>`
                + ` <span class="tn-muted">${esc(src.last_error)}</span>`;
        }
        if (src.last_ok) return `<span class="tn-src-ok">${esc(views.when(src.last_ok))}</span>`;
        return `<span class="tn-muted">${esc(t('threatnews.sources.never'))}</span>`;
    }

    function toggle(src) {
        const busy = state.busy ? 'disabled' : '';
        const label = t('threatnews.sources.enabled_for', { name: src.name || src.id });
        if (!isAdmin()) return esc(src.enabled ? t('threatnews.sources.on') : t('threatnews.sources.off'));
        return `<input type="checkbox" ${src.enabled ? 'checked' : ''} ${busy} aria-label="${esc(label)}" `
            + `data-on-change="Omnia.threatNews.sources.setEnabled" data-args="${esc(JSON.stringify([String(src.id), '$checked']))}">`;
    }

    function licence(src) {
        const url = Omnia.threatNews.view.safeLink(src.licence_url);
        const scope = src.summary_allowed ? t('threatnews.sources.summary_allowed') : t('threatnews.sources.title_only');
        return `<details class="tn-licence"><summary>${esc(src.licence_name || t('threatnews.sources.licence'))}</summary>
                <p class="tn-licence-text">${esc(src.licence || src.licence_text || '')}</p>
                ${url ? `<p><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(t('threatnews.sources.licence_link'))} ↗</a></p>` : ''}
            </details><span class="tn-muted">${esc(scope)}</span>`;
    }

    function row(src) {
        return `<tr>
            <td>${toggle(src)}</td>
            <td>${esc(src.name || src.id)}</td>
            <td>${esc(Omnia.threatNews.view.countryName(src.country))}</td>
            <td>${stateCell(src)}</td>
            <td>${licence(src)}</td>
        </tr>`;
    }

    function render() {
        if (!state.slot) return;
        if (!state.sources.length) {
            state.slot.innerHTML = '';
            return;
        }
        const busy = state.busy ? 'disabled' : '';
        const head = ['threatnews.sources.enabled', 'threatnews.sources.name', 'threatnews.sources.country',
            'threatnews.sources.state', 'threatnews.sources.licence'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const refresh = isAdmin()
            ? `<button type="button" class="btn" ${busy} data-on-click="Omnia.threatNews.sources.refresh">${esc(t('threatnews.sources.refresh'))}</button>`
            : '';
        state.slot.innerHTML = `
            <details class="tn-sources glass-panel">
                <summary>${esc(t('threatnews.sources.title'))}</summary>
                <p class="tn-muted">${esc(t('threatnews.sources.help'))}</p>
                <div class="tn-table-wrap"><table class="tn-table"><thead><tr>${head}</tr></thead>
                <tbody>${state.sources.map(row).join('')}</tbody></table></div>
                <div class="tn-detail-actions">${refresh}</div>
                ${isAdmin() ? '<div id="tn-alerts-slot"></div>' : ''}
            </details>`;
        // keep the panel open after a change made inside it
        if (state.open) state.slot.querySelector('details').open = true;
        // the e-mail / Telegram summary settings (threat_news_alerts_settings.js, Admin only)
        const alerts = state.slot.querySelector('#tn-alerts-slot');
        if (alerts && window.OmniaThreatNewsAlerts) window.OmniaThreatNewsAlerts.mount(alerts);
    }

    async function setEnabled(id, enabled) {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        state.open = true;
        render();
        try {
            await Omnia.api.put(`/api/threat-news/sources/${encodeURIComponent(id)}`, { enabled: !!enabled });
            toast(t('threatnews.sources.saved'), 'success');
        } catch (e) {
            console.debug('News source not saved', e);
            if (!e || e.status !== 403) toast(t('threatnews.sources.save_error'), 'error');
        }
        state.busy = false;
        if (typeof state.onChange === 'function') state.onChange();
    }

    async function refresh() {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        state.open = true;
        render();
        try {
            await Omnia.api.post('/api/threat-news/refresh', {});
            toast(t('threatnews.sources.refresh_started'), 'info');
        } catch (e) {
            console.debug('News refresh refused', e);
            const code = e && e.code;
            if (code === 'env_off') toast(t('threatnews.sources.refresh_env_off'), 'warning');
            else if (code === 'running') toast(t('threatnews.sources.refresh_running'), 'info');
            else if (!e || e.status !== 403) toast(t('threatnews.sources.refresh_error'), 'error');
        }
        state.busy = false;
        render();
    }

    function mount(slot, sources, onChange) {
        state.slot = slot;
        state.sources = Array.isArray(sources) ? sources : [];
        state.onChange = onChange;
        render();
    }

    Omnia.threatNews = Omnia.threatNews || {};
    Omnia.threatNews.sources = { mount, setEnabled, refresh };
})(window);
