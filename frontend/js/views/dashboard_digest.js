// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: card "Morning summary" (latest morning digest) on the home view (Structure Monitor)
// Also exports Omnia.digests.format, the small formatting helpers shared with views/digests.js.
// The digest text may be written by the AI model: it is plain text, always escaped, and its line
// breaks are kept by the CSS class .digest-text (white-space: pre-line), never by adding markup.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const esc = (value) => escapeHTML(value);

    function formatTime(iso, dateOnly) {
        if (!iso) return '';
        const date = new Date(iso);
        if (isNaN(date.getTime())) return String(iso);
        const lang = window.currentLang || 'it';
        try {
            return dateOnly ? date.toLocaleDateString(lang) : date.toLocaleString(lang);
        } catch (e) {
            return dateOnly ? date.toLocaleDateString() : date.toLocaleString();
        }
    }

    // "Period: <start> – <end>"; weekly digests show dates only
    function period(digest) {
        const dateOnly = digest.kind === 'weekly';
        return t('digests.period', {
            start: esc(formatTime(digest.period_start, dateOnly)),
            end: esc(formatTime(digest.period_end, dateOnly))
        });
    }

    function sourceBadge(digest) {
        const source = digest.source === 'ai' ? 'ai' : 'template';
        // Escaped once, where it enters the attribute
        const model = source === 'ai' && digest.model ? t('digests.model', { model: String(digest.model) }) : '';
        return `<span class="digest-badge digest-badge-${source}" ${model ? `title="${esc(model)}"` : ''}>${t('digests.source.' + source)}</span>`;
    }

    function textBlock(digest) {
        return `<div class="digest-text">${esc(digest.text)}</div>`;
    }

    Omnia.digests = Object.assign(Omnia.digests || {}, { format: { formatTime, period, sourceBadge, textBlock } });

    // --- home card ------------------------------------------------------------------------

    function historyButton() {
        const args = esc(JSON.stringify(['riepiloghi', t('digests.title')]));
        return `<button type="button" class="panel-btn" data-on-click="loadView" data-args="${args}">${t('digests.card.open_history')}</button>`;
    }

    function cardBody(result) {
        if (result.state === 'unavailable') return `<p class="digest-card-state">${t('digests.unavailable')}</p>`;
        if (result.state === 'error') {
            return `<p class="digest-card-state digest-card-error" role="alert">${t('digests.card.error')}
                <button type="button" class="panel-btn" data-on-click="OmniaDashboardDigest.refresh">${t('digests.retry')}</button></p>`;
        }
        if (result.state === 'loading') return `<p class="digest-card-state">${t('loading')}</p>`;
        const digest = result.digest;
        // only an Admin can switch the digests on: the others are not sent to Configurazione (V3-25)
        const admin = typeof window.canDo === 'function' && window.canDo('admin');
        if (!digest) return `<p class="digest-card-state">${t(admin ? 'digests.card.empty' : 'digests.card.empty_user')}</p>`;
        return `
            <div class="digest-meta">${sourceBadge(digest)}<span>${period(digest)}</span></div>
            ${textBlock(digest)}`;
    }

    function render(slot, result) {
        if (!slot || !slot.isConnected) return;
        slot.innerHTML = `
            <div class="workspace-panel digest-card">
                <div class="workspace-panel-header">
                    <h2 class="workspace-panel-title"><span>☀️</span> ${t('digests.card.title')}</h2>
                    ${historyButton()}
                </div>
                <div class="digest-card-body" aria-live="polite">${cardBody(result)}</div>
            </div>`;
    }

    async function fetchLatest() {
        try {
            const { ok, status, data: body } = await Omnia.api.get('/api/digests?kind=morning&limit=1', { withStatus: true });
            if (status === 404) return { state: 'unavailable' };
            if (!ok) return { state: 'error' };
            const list = Array.isArray(body && body.digests) ? body.digests : [];
            return { state: 'ok', digest: list[0] || null };
        } catch (e) {
            console.debug('Morning summary card: loading failed', e);
            return { state: 'error' };
        }
    }

    let currentSlot = null;

    async function mount(slot) {
        currentSlot = slot;
        // the digests cover the whole network: a user of one site gets no card instead of an error (V3-7)
        if (Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function' && !Omnia.access.reachesWholeNetwork()) {
            if (slot) slot.replaceChildren();
            return;
        }
        render(slot, { state: 'loading' });
        render(slot, await fetchLatest());
    }

    Omnia.digests.mountDashboardCard = mount;
    window.OmniaDashboardDigest = { refresh: () => mount(currentSlot) };
})();
