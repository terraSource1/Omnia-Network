// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): the lower panels of Settings → "Updates": malware rules (installed
// version, source, signature, "update the rules automatically"), weekly cleanup (retention days with the
// server's minimums, last report, "Run now") and the history of updates, rule packages and cleanups.
// Pure renderers: the state comes from updates_view.js, which also wires the buttons.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // the server's minimum retention days (backend/src/housekeeping.rs)
    const MIN_THREAT_DAYS = 90;
    const MIN_LOG_DAYS = 30;

    const ui = () => Omnia.updates.ui;
    const labels = () => Omnia.updates.labels;
    const esc = value => ui().esc(value);

    function dash(value) {
        return value === null || value === undefined || value === '' ? '—' : String(value);
    }

    // ------------------------------------------------------------------ malware rules

    // the built-in rules have no version of their own: say "built-in", never "not verified"
    function versionText(rules) {
        if (rules.source === 'builtin' && !rules.version) return t('updates.rules.builtin');
        return dash(rules.version);
    }

    // "not verified" only for a downloaded package whose signature did not check out
    function verifiedBadge(rules) {
        if (rules.source !== 'bundle') return '';
        return rules.verified === true
            ? `<span class="updates-good">✅ ${esc(t('updates.rules.verified_yes'))}</span>`
            : `<span class="updates-bad">⚠️ ${esc(t('updates.rules.verified_no'))}</span>`;
    }

    function rules(status) {
        const r = status.rules && typeof status.rules === 'object' ? status.rules : {};
        return `<section class="updates-panel" id="updates-rules" aria-labelledby="updates-rules-title">
                <h4 id="updates-rules-title">🧬 ${esc(t('updates.rules.title'))}</h4>
                <p class="updates-help">${esc(t('updates.rules.desc'))}</p>
                <dl class="updates-facts">
                    <dt>${esc(t('updates.rules.version'))}</dt><dd><strong>${esc(versionText(r))}</strong> ${verifiedBadge(r)}</dd>
                    <dt>${esc(t('updates.rules.installed_at'))}</dt><dd>${esc(dash(ui().when(r.installed_at)))}</dd>
                    <dt>${esc(t('updates.rules.source'))}</dt><dd>${esc(r.source ? ui().label(labels().RULES_SOURCE, r.source) : '—')}</dd>
                </dl>
                <label class="updates-switch" for="updates-rules-auto">
                    <input type="checkbox" id="updates-rules-auto" ${status.rules_auto ? 'checked' : ''} data-on-change="Omnia.updates.view.setRulesAuto" data-args='["$checked"]'>
                    <span>${esc(t('updates.rules.auto'))}</span>
                </label>
                <p class="updates-help">${esc(t('updates.rules.auto_help'))}</p>
            </section>`;
    }

    // ------------------------------------------------------------------ weekly cleanup

    function reportValue(key, value) {
        if (typeof value === 'boolean') return t(value ? 'updates.yes' : 'updates.no');
        if (key === 'bytes_freed' || key === 'db_bytes_before' || key === 'db_bytes_after') return ui().size(value);
        return String(Number(value));
    }

    // the numbers and yes/no values of the last report; text values (paths, notes) are not shown
    function report(last) {
        if (!last || typeof last !== 'object') return '';
        const rows = Object.keys(last)
            .filter(key => typeof last[key] === 'boolean' || (typeof last[key] === 'number' && Number.isFinite(last[key])))
            .map(key => `<dt>${esc(ui().has(labels().REPORT, key) ? t(labels().REPORT[key]) : key)}</dt><dd>${esc(reportValue(key, last[key]))}</dd>`)
            .join('');
        if (!rows) return '';
        return `<h5>${esc(t('updates.hk.report_title'))}</h5><dl class="updates-facts updates-report">${rows}</dl>`;
    }

    function dayField(id, label, value, min) {
        const days = Number(value);
        const shown = value !== null && value !== undefined && Number.isFinite(days) ? String(days) : '';
        return `<label class="updates-field" for="${esc(id)}">${esc(t(label, { min: Number(min) }))}
                <input type="number" id="${esc(id)}" min="${Number(min)}" max="3650" step="1" value="${esc(shown)}">
            </label>`;
    }

    function housekeeping(hk, busy) {
        if (!hk) {
            return `<section class="updates-panel" id="updates-hk"><h4>🧹 ${esc(t('updates.hk.title'))}</h4>
                <p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.hk.load_error'))}</p></section>`;
        }
        const lastRun = hk.last_run_at ? t('updates.hk.last_run', { when: ui().when(hk.last_run_at) }) : t('updates.hk.never');
        const nextRun = hk.enabled && hk.next_run_at ? t('updates.hk.next_run', { when: ui().when(hk.next_run_at) }) : '';
        return `<section class="updates-panel" id="updates-hk" aria-labelledby="updates-hk-title">
                <h4 id="updates-hk-title">🧹 ${esc(t('updates.hk.title'))}</h4>
                <p class="updates-help">${esc(t('updates.hk.desc'))}</p>
                <label class="updates-switch" for="updates-hk-enabled">
                    <input type="checkbox" id="updates-hk-enabled" ${hk.enabled ? 'checked' : ''}>
                    <span>${esc(t('updates.hk.enabled'))}</span>
                </label>
                <div class="updates-row">
                    ${dayField('updates-hk-threat-days', 'updates.hk.threat_days', hk.threat_days, MIN_THREAT_DAYS)}
                    ${dayField('updates-hk-log-days', 'updates.hk.log_days', hk.log_days, MIN_LOG_DAYS)}
                </div>
                <div class="updates-row">
                    <button type="button" class="btn primary" data-on-click="Omnia.updates.view.saveHousekeeping"${busy ? ' disabled' : ''}>${esc(t('updates.hk.save'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.updates.view.runHousekeeping"${busy ? ' disabled' : ''}>${esc(t('updates.hk.run_now'))}</button>
                </div>
                <p class="updates-muted">${esc(lastRun)}${nextRun ? ` · ${esc(nextRun)}` : ''}</p>
                ${report(hk.last_report)}
            </section>`;
    }

    // ------------------------------------------------------------------ history

    function change(item) {
        const from = String(item.from_version || '');
        const to = String(item.to_version || '');
        if (from && to) return `${from} → ${to}`;
        return from || to || '—';
    }

    function resultCell(item) {
        const cls = item.result === 'ok' || item.result === 'verified' ? 'updates-good'
            : (item.result === 'failed' || item.result === 'rolled_back' ? 'updates-bad' : 'updates-plain');
        return `<span class="${cls}">${esc(ui().label(labels().RESULT, item.result))}</span>`;
    }

    function historyRow(item) {
        return `<tr>
                <td>${esc(dash(ui().when(item.started_at)))}</td>
                <td>${esc(ui().label(labels().KIND, item.kind))}</td>
                <td><code>${esc(change(item))}</code>${item.source === 'import'
        ? ` <span class="updates-tag">${esc(t('updates.history.source_import'))}</span>` : ''}</td>
                <td>${resultCell(item)}</td>
                <td>${esc(ui().errorText(item.code))}</td>
            </tr>`;
    }

    function kindFilter(kind) {
        const options = [['', 'updates.history.all'], ...Object.keys(labels().KIND).map(id => [id, labels().KIND[id]])]
            .map(([id, key]) => `<option value="${esc(id)}"${kind === id ? ' selected' : ''}>${esc(t(key))}</option>`).join('');
        return `<label class="updates-field updates-field-inline" for="updates-history-kind">${esc(t('updates.history.filter'))}
                <select id="updates-history-kind" data-on-change="Omnia.updates.view.setHistoryKind" data-args='["$value"]'>${options}</select>
            </label>`;
    }

    // items: null when the history could not be read
    function history(items, kind) {
        let body;
        if (!Array.isArray(items)) {
            body = `<p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.history.load_error'))}</p>`;
        } else if (!items.length) {
            body = `<p class="updates-muted">${esc(t('updates.history.empty'))}</p>`;
        } else {
            body = `<div class="updates-table-wrap"><table class="updates-table">
                    <thead><tr>
                        <th>${esc(t('updates.history.col.date'))}</th><th>${esc(t('updates.history.col.kind'))}</th>
                        <th>${esc(t('updates.history.col.change'))}</th><th>${esc(t('updates.history.col.result'))}</th>
                        <th>${esc(t('updates.history.col.reason'))}</th>
                    </tr></thead>
                    <tbody>${items.map(historyRow).join('')}</tbody>
                </table></div>`;
        }
        return `<section class="updates-panel" id="updates-history" aria-labelledby="updates-history-title">
                <div class="updates-panel-head">
                    <h4 id="updates-history-title">📜 ${esc(t('updates.history.title'))}</h4>
                    ${kindFilter(kind)}
                </div>
                ${body}
            </section>`;
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.panels = { rules, housekeeping, history, MIN_THREAT_DAYS, MIN_LOG_DAYS };
})(window);
