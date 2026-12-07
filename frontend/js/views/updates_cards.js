// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): the main card of Settings → "Updates": the running version, the channel
// and daily-check switches, "Check now", the available version (security notice first, notes in the
// user's language as plain text), the download → install steps and every install state (downloading,
// ready, installing, installed, rolled back) or, where Omnia cannot replace itself, the manual steps.
// Pure renderers: the state comes from updates_view.js, which also wires the buttons.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ui = () => Omnia.updates.ui;
    const labels = () => Omnia.updates.labels;
    const esc = value => ui().esc(value);

    function switchRow(id, checked, handler, text, help) {
        return `<label class="updates-switch" for="${esc(id)}">
                <input type="checkbox" id="${esc(id)}" ${checked ? 'checked' : ''} data-on-change="${esc(handler)}" data-args='["$checked"]'>
                <span>${esc(text)}</span>
            </label>
            ${help ? `<p class="updates-help">${esc(help)}</p>` : ''}`;
    }

    function channelSelect(channel) {
        const options = Object.keys(labels().CHANNEL).map(id =>
            `<option value="${esc(id)}"${channel === id ? ' selected' : ''}>${esc(t(labels().CHANNEL[id]))}</option>`).join('');
        return `<label class="updates-field" for="updates-channel">${esc(t('updates.channel'))}
                <select id="updates-channel" data-on-change="Omnia.updates.view.setChannel" data-args='["$value"]'>${options}</select>
            </label>`;
    }

    function lastCheck(s) {
        if (!s.last_check_at) return `<p class="updates-muted">${esc(t('updates.last_check_never'))}</p>`;
        const when = `<p class="updates-muted">${esc(t('updates.last_check', { when: ui().when(s.last_check_at) }))}</p>`;
        // GitHub answers "not found" while no version is published yet: news, not a fault to fix
        if (s.last_check_code === 'not_found') return `${when}<p class="updates-muted" role="status">${esc(t('updates.no_release_published'))}</p>`;
        const problem = ui().errorText(s.last_check_code);
        return `${when}
            ${problem ? `<p class="updates-banner updates-banner-warn" role="status">${esc(problem)}</p>` : ''}`;
    }

    function overview(s, busy) {
        return `<div class="updates-overview">
                <dl class="updates-facts">
                    <dt>${esc(t('updates.running_version'))}</dt><dd><strong>${esc(s.version)}</strong></dd>
                    <dt>${esc(t('updates.platform'))}</dt><dd><code>${esc(s.platform)}</code></dd>
                </dl>
                <div class="updates-controls">
                    ${channelSelect(s.channel)}
                    ${switchRow('updates-check-enabled', !!s.check_enabled, 'Omnia.updates.view.setCheckEnabled',
        t('updates.check_enabled'), t('updates.check_enabled_help'))}
                    <button type="button" class="btn" id="updates-check-now" data-on-click="Omnia.updates.view.checkNow"${busy ? ' disabled' : ''}>
                        ${esc(busy ? t('updates.checking') : t('updates.check_now'))}</button>
                </div>
                ${lastCheck(s)}
            </div>`;
    }

    // ------------------------------------------------------------------ install states

    function rolledBackBanner(s) {
        return `<div class="updates-banner updates-banner-danger" role="alert" id="updates-rolled-back">
                <strong>${esc(t('updates.state.rolled_back_title'))}</strong>
                <p>${esc(t('updates.state.rolled_back_text', { version: String(s.version || '') }))}</p>
                <button type="button" class="btn" data-on-click="Omnia.updates.view.dismiss">${esc(t('updates.state.rolled_back_ok'))}</button>
            </div>`;
    }

    function restartBox(slowMinutes) {
        const slow = slowMinutes > 0
            ? `<p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.restart.slow', { minutes: Number(slowMinutes) }))}</p>
                <button type="button" class="btn" data-on-click="Omnia.updates.restart.reloadNow">${esc(t('updates.restart.reload'))}</button>`
            : '';
        return `<div class="updates-banner updates-banner-info updates-restart" role="status" aria-live="polite" id="updates-restarting">
                <strong>${esc(t('updates.restart.title'))}</strong>
                <p>${esc(t('updates.restart.text'))}</p>
                ${slow}
            </div>`;
    }

    function manualBox(reason, version) {
        const known = reason && ui().has(labels().MANUAL, reason);
        const text = known ? t(labels().MANUAL[reason], { version: String(version || '') }) : t('updates.manual.unknown');
        return `<div class="updates-manual" id="updates-manual" data-reason="${esc(known ? reason : 'unknown')}">
                <strong>${esc(t('updates.manual.title'))}</strong>
                <p>${esc(text)}</p>
                <p class="updates-muted">${esc(t('updates.manual.docs'))}</p>
            </div>`;
    }

    // what the Admin can do with the available version now
    function step(s, latest, busy) {
        if (!s.can_self_update) return manualBox(s.manual_reason, latest.version);
        if (s.state === 'downloading') {
            return `<p class="updates-progress" role="status">⏳ ${esc(t('updates.state.downloading', { version: String(latest.version) }))}</p>`;
        }
        if (s.state === 'ready') {
            return `<p class="updates-ok">✅ ${esc(t('updates.state.ready', { version: String(latest.version) }))}</p>
                <button type="button" class="btn primary" id="updates-install" data-on-click="Omnia.updates.view.install"${busy ? ' disabled' : ''}>
                    ${esc(t('updates.install', { version: String(latest.version) }))}</button>`;
        }
        if (s.state === 'installing' || s.state === 'installed') return '';
        return `<p class="updates-help">${esc(t('updates.download_help'))}</p>
            <button type="button" class="btn primary" id="updates-download" data-on-click="Omnia.updates.view.download"${busy ? ' disabled' : ''}>
                ${esc(t('updates.download'))}</button>`;
    }

    function latestCard(s, busy) {
        const latest = s.latest;
        const security = latest.security === true;
        const text = ui().notes(latest.notes);
        const meta = [
            latest.published_at ? t('updates.latest.published', { date: ui().when(latest.published_at) }) : '',
            ui().size(latest.size) ? t('updates.latest.size', { size: ui().size(latest.size) }) : ''
        ].filter(Boolean).map(m => `<span>${esc(m)}</span>`).join('');
        return `<section class="updates-latest${security ? ' updates-latest-security' : ''}" id="updates-latest" aria-labelledby="updates-latest-title">
                ${security ? `<p class="updates-security" role="alert"><span class="updates-security-badge">🛡️ ${esc(t('updates.latest.security_badge'))}</span>
                    ${esc(t('updates.latest.security_text'))}</p>` : ''}
                <h4 id="updates-latest-title">${esc(t('updates.latest.title', { version: String(latest.version) }))}
                    ${latest.channel === 'beta' ? `<span class="updates-tag">${esc(t('updates.latest.channel_beta'))}</span>` : ''}</h4>
                <p class="updates-meta">${meta}</p>
                <h5>${esc(t('updates.latest.notes'))}</h5>
                <div class="updates-notes">${esc(text || t('updates.latest.no_notes'))}</div>
                <div class="updates-step">${step(s, latest, busy)}</div>
            </section>`;
    }

    function stateBanner(s) {
        if (s.state === 'installed') {
            return `<p class="updates-banner updates-banner-info" role="status" id="updates-installed">${esc(t('updates.state.installed'))}</p>`;
        }
        if (s.state === 'installing') {
            return `<p class="updates-banner updates-banner-info" role="status">${esc(t('updates.state.installing'))}</p>`;
        }
        return '';
    }

    // view: { status, busy, restarting, slowMinutes }
    function main(view) {
        const s = view.status;
        const busy = !!view.busy;
        const top = s.state === 'rolled_back' ? rolledBackBanner(s) : '';
        if (view.restarting) return `${top}${restartBox(view.slowMinutes)}`;
        const hasLatest = s.latest && typeof s.latest === 'object' && s.latest.version;
        const body = hasLatest
            ? latestCard(s, busy)
            : (s.last_check_at && !s.last_check_code ? `<p class="updates-ok" id="updates-up-to-date">✅ ${esc(t('updates.up_to_date'))}</p>` : '');
        return `${top}${stateBanner(s)}${overview(s, busy)}${body}`;
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.cards = { main, manualBox, restartBox };
})(window);
