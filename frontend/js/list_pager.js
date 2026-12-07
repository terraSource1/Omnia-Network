// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Previous/next controls for paged lists (session 9)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Omnia.pager.render({ total, limit, offset, action }) returns the bar as HTML: "1–100 of 3,250"
// with previous/next buttons calling the data-on-click handler `action` with the new offset.
// Nothing is shown when one page holds everything.
(function() {
    function render(page) {
        const total = Math.max(0, Number(page.total) || 0);
        const limit = Math.max(1, Number(page.limit) || 1);
        const offset = Math.max(0, Number(page.offset) || 0);
        if (total <= limit && offset === 0) return '';
        const first = total === 0 ? 0 : Math.min(offset + 1, total);
        const last = Math.min(offset + limit, total);
        const action = escapeHTML(page.action);
        const button = (label, target, enabled) => `<button type="button" class="panel-btn list-pager-btn" ${enabled ? '' : 'disabled'} `
            + `data-on-click="${action}" data-args="${escapeHTML(JSON.stringify([target]))}">${escapeHTML(label)}</button>`;
        return `<div class="list-pager">`
            + button(`‹ ${t('scale.pager.previous')}`, Math.max(0, offset - limit), offset > 0)
            + `<span class="list-pager-label">${escapeHTML(t('scale.pager.range', {
                first: first.toLocaleString(), last: last.toLocaleString(), total: total.toLocaleString(),
            }))}</span>`
            + button(`${t('scale.pager.next')} ›`, offset + limit, last < total)
            + `</div>`;
    }

    Omnia.pager = { render };
})();
