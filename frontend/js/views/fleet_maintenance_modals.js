// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Automatic maintenance (session 20a-man): the device panel (signals, due items, history of checks
// with edit from the Operational role and delete for Administrators, as the server allows) and
// the "Record a check" form with the plan's checklist. A check recorded for a due item sends its
// due_id, so the server closes it and plans the next one. Device names and every stored text
// come from scans and users: escaped. Paths and shapes: views/maintenance_api.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const A = () => Omnia.maintenance.api;
    const page = () => Omnia.maintenance.page;
    const SCORES = [5, 4, 3, 2, 1];

    // the open panel: its device, its history, and the form's due item or edited check; a form
    // opened from elsewhere (the inventory's device window) brings the device's name and area and
    // what to do once saved (`after`)
    const state = { key: '', status: 'loading', code: '', checks: [], due: null, editing: null, from: null };

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function assetOf(key) {
        return page().state.assets.find(a => a.key === key || a.also.includes(key)) || { key, kind: '', name: key, address: '', category: 'other', vendor: '', model: '', lastSeen: null, online: null, area: '', also: [] };
    }

    function modal(html) {
        const area = document.getElementById('modal-content-area');
        const overlay = document.getElementById('modal-overlay');
        if (!area || !overlay) return null;
        area.classList.add('modal-wide');
        area.innerHTML = html;
        overlay.style.display = 'flex';
        return area;
    }

    function currentUserName() {
        return typeof currentUser !== 'undefined' && currentUser && currentUser.username ? String(currentUser.username) : '';
    }

    // ---- the device panel -------------------------------------------------------------------------
    function signalItem(s) {
        // the measured values (count, percent, mount...); the record that raised it is not shown
        const params = Object.entries(s.params).filter(([k, v]) => k !== 'source' && v !== null && v !== '').slice(0, 4).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ');
        return `<li><span class="mnt-sev mnt-sev-${esc(A().SEVERITY_KEYS[s.severity] ? s.severity : 'info')}">${esc(A().label(A().SEVERITY_KEYS, s.severity))}</span>
            ${esc(A().label(A().SIGNAL_KEYS, s.code))} <small class="mnt-muted">${esc(t('maintenance.panel.since', { when: A().when(s.since) }))}${params ? ' · ' + esc(params) : ''}</small></li>`;
    }

    function dueItem(d) {
        return `<li><span class="mnt-due mnt-due-${esc(d.state)}">${esc(A().label(A().DUE_KEYS, d.state))}</span>
            ${esc(A().label(A().PLAN_KIND_KEYS, d.planKind))} · ${esc(A().when(d.dueDate, true))}
            <button type="button" class="panel-btn" data-requires="operational" data-on-click="Omnia.maintenance.panel.recordForDue" data-args="${esc(JSON.stringify([d.id]))}">${esc(t('maintenance.panel.record_for_due'))}</button></li>`;
    }

    function checklistSummary(c) {
        const failed = c.checklist.filter(i => !i.done).map(i => i.item);
        if (!c.checklist.length) return '';
        return failed.length ? t('maintenance.check.failed_items', { items: failed.join(', ') }) : t('maintenance.check.all_items_ok');
    }

    function historyRow(c) {
        const summary = checklistSummary(c);
        return `<tr>
            <td>${esc(A().when(c.checkedOn, true))}</td>
            <td><span class="mnt-state mnt-state-${esc(c.state)}">${esc(A().label(A().STATE_KEYS, c.state))}</span>${c.planKind ? `<br><small>${esc(A().label(A().PLAN_KIND_KEYS, c.planKind))}</small>` : ''}</td>
            <td>${c.score === null ? '—' : esc(t('maintenance.check.score_value', { score: c.score }))}</td>
            <td>${esc(c.operator || t('maintenance.check.operator_none'))}</td>
            <td>${esc(c.notes)}${summary ? `<br><small class="mnt-muted">${esc(summary)}</small>` : ''}</td>
            <td class="mnt-right mnt-nowrap">
                <button type="button" class="panel-btn" data-requires="operational" data-on-click="Omnia.maintenance.panel.editCheck" data-args="${esc(JSON.stringify([c.id]))}" title="${esc(t('maintenance.check.edit'))}" aria-label="${esc(t('maintenance.check.edit'))}">${Omnia.icons.get('edit', 14)}</button>
                <button type="button" class="panel-btn mnt-danger" data-requires="admin" data-on-click="Omnia.maintenance.panel.deleteCheck" data-args="${esc(JSON.stringify([c.id]))}" title="${esc(t('maintenance.check.delete'))}" aria-label="${esc(t('maintenance.check.delete'))}">${Omnia.icons.get('trash', 14)}</button>
            </td>
        </tr>`;
    }

    function history() {
        if (state.status === 'loading') return `<p>${esc(t('maintenance.loading'))}</p>`;
        if (state.status !== 'ok') return `<p class="mnt-bad" role="alert">${esc(A().refusalText(state.code))}</p>`;
        if (!state.checks.length) return `<p class="mnt-muted" id="mnt-history-empty">${esc(t('maintenance.panel.no_checks'))}</p>`;
        return `<div class="mnt-table-wrap"><table class="tech-table" id="mnt-history-table"><thead><tr>
            <th scope="col">${esc(t('maintenance.check.date'))}</th><th scope="col">${esc(t('maintenance.check.state'))}</th>
            <th scope="col">${esc(t('maintenance.check.score'))}</th><th scope="col">${esc(t('maintenance.check.operator'))}</th>
            <th scope="col">${esc(t('maintenance.check.notes'))}</th><th scope="col" class="mnt-right">${esc(t('maintenance.col.actions'))}</th>
            </tr></thead><tbody>${state.checks.map(c => historyRow(c)).join('')}</tbody></table></div>`;
    }

    function panelHtml() {
        const a = assetOf(state.key);
        const signals = page().state.signals.get(a.key) || [];
        const due = page().openDue(a.key);
        const facts = [
            [t('maintenance.col.kind'), A().label(A().KIND_KEYS, a.kind)], [t('maintenance.col.category'), A().label(A().CATEGORY_KEYS, a.category)],
            [t('maintenance.panel.address'), a.address], [t('maintenance.panel.model'), [a.vendor, a.model].filter(Boolean).join(' ')],
            [t('maintenance.col.area'), a.area], [t('maintenance.col.last_seen'), A().when(a.lastSeen)],
            [t('maintenance.panel.also'), a.also.join(', ')]
        ].filter(([, v]) => v && v !== '—');
        const pageLink = A().DEVICE_PAGES[a.kind]
            ? `<button type="button" class="panel-btn" data-on-click="Omnia.maintenance.panel.openDevicePage" data-args="${esc(JSON.stringify([a.kind]))}">↗ ${esc(t('maintenance.open_device_page'))}</button>` : '';
        return `<div class="mnt-panel" id="mnt-panel">
            <div class="mnt-panel-head">
                <h2>${esc(a.name || a.address || a.key)}</h2>
                <button type="button" class="panel-btn" data-on-click="closeModal" aria-label="${esc(t('maintenance.close'))}">✕</button>
            </div>
            <dl class="mnt-facts">${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
            <div class="mnt-actions">
                <button type="button" class="panel-btn primary" data-requires="operational" data-on-click="Omnia.maintenance.panel.openCheckForm" data-args="${esc(JSON.stringify([a.key]))}">${esc(t('maintenance.record_check'))}</button>
                ${pageLink}
            </div>
            <h3>${esc(t('maintenance.panel.signals'))}</h3>
            ${signals.length ? `<ul class="mnt-list" id="mnt-panel-signals">${signals.map(s => signalItem(s)).join('')}</ul>` : `<p class="mnt-muted">${esc(t('maintenance.panel.no_signals'))}</p>`}
            <h3>${esc(t('maintenance.panel.due'))}</h3>
            ${due.length ? `<ul class="mnt-list" id="mnt-panel-due">${due.map(d => dueItem(d)).join('')}</ul>` : `<p class="mnt-muted">${esc(t('maintenance.panel.no_due'))}</p>`}
            <h3>${esc(t('maintenance.panel.history'))}</h3>
            <div id="mnt-panel-history">${history()}</div>
        </div>`;
    }

    async function open(key) {
        Object.assign(state, { key: String(key || ''), status: 'loading', code: '', checks: [], due: null, editing: null, from: null });
        modal(panelHtml());
        const asked = state.key;
        const res = await A().loadChecks({ key: asked });
        if (state.key !== asked) return; // another device was opened meanwhile
        state.status = res.ok ? 'ok' : 'error';
        state.code = res.code;
        state.checks = res.items;
        const slot = document.getElementById('mnt-panel-history');
        if (slot) slot.innerHTML = history();
    }

    function openDevicePage(kind) {
        if (typeof window.closeModal === 'function') window.closeModal();
        page().openDevicePage(kind);
    }

    // ---- the check form ---------------------------------------------------------------------------
    function deviceField(key) {
        if (key) return `<p class="mnt-form-device"><strong>${esc((state.from && state.from.name) || assetOf(key).name || key)}</strong></p>`;
        const assets = page().state.assets;
        if (!assets.length) return `<p class="mnt-muted">${esc(t('maintenance.empty.no_devices'))}</p>`;
        return `<label class="mnt-field mnt-field-wide">${esc(t('maintenance.check.device'))}
            <select id="mnt-check-key" class="panel-select" required>${assets.map(a => `<option value="${esc(a.key)}">${esc(a.name || a.address || a.key)}${a.address && a.name ? ' (' + esc(a.address) + ')' : ''}</option>`).join('')}</select></label>`;
    }

    function checklistField(items) {
        if (!items.length) return '';
        return `<fieldset class="mnt-field-wide mnt-checklist" id="mnt-check-checklist"><legend>${esc(t('maintenance.check.checklist'))}</legend>
            ${items.map((i, n) => `<label><input type="checkbox" id="mnt-check-item-${n}" data-item="${esc(i.item)}"${i.done ? ' checked' : ''}> ${esc(i.item)}</label>`).join('')}
        </fieldset>`;
    }

    function formHtml(key, base) {
        const states = Object.keys(A().STATE_KEYS).map(code => `<option value="${esc(code)}"${code === base.state ? ' selected' : ''}>${esc(t(A().STATE_KEYS[code]))}</option>`).join('');
        const scores = SCORES.map(n => `<option value="${n}"${n === base.score ? ' selected' : ''}>${esc(t('maintenance.check.score_value', { score: n }))}</option>`).join('');
        const title = state.editing ? t('maintenance.check.edit_title') : t('maintenance.check.title');
        const dueNote = state.due ? `<p class="mnt-muted" id="mnt-check-due">${esc(t('maintenance.check.for_due', { kind: A().label(A().PLAN_KIND_KEYS, state.due.planKind), date: A().when(state.due.dueDate, true) }))}</p>` : '';
        return `<form class="mnt-panel" id="mnt-check-form" data-on-submit="Omnia.maintenance.panel.submitCheck" data-prevent="1">
            <div class="mnt-panel-head"><h2>${esc(title)}</h2>
                <button type="button" class="panel-btn" data-on-click="closeModal" aria-label="${esc(t('maintenance.close'))}">✕</button></div>
            ${deviceField(key)}${dueNote}
            <div class="mnt-form-grid">
                <label class="mnt-field">${esc(t('maintenance.check.state'))}<select id="mnt-check-state" class="panel-select">${states}</select></label>
                <label class="mnt-field">${esc(t('maintenance.check.score'))}<select id="mnt-check-score" class="panel-select">
                    <option value="">${esc(t('maintenance.check.score_none'))}</option>${scores}</select></label>
                <label class="mnt-field">${esc(t('maintenance.check.date'))}<input type="date" id="mnt-check-date" class="panel-search-input" value="${esc(base.checkedOn)}" required></label>
                <label class="mnt-field">${esc(t('maintenance.check.operator'))}<input type="text" id="mnt-check-operator" class="panel-search-input" value="${esc(base.operator)}" maxlength="100" autocomplete="off">
                    <small>${esc(t('maintenance.check.operator_hint'))}</small></label>
                <label class="mnt-field mnt-field-wide">${esc(t('maintenance.check.area'))}<input type="text" id="mnt-check-area" class="panel-search-input" value="${esc(base.area)}" maxlength="200" autocomplete="off"></label>
                ${checklistField(base.checklist)}
                <label class="mnt-field mnt-field-wide">${esc(t('maintenance.check.notes'))}<textarea id="mnt-check-notes" class="panel-search-input" rows="3" maxlength="4000">${esc(base.notes)}</textarea></label>
            </div>
            <p class="mnt-bad" id="mnt-check-error" role="alert"></p>
            <div class="mnt-actions mnt-right">
                <button type="button" class="panel-btn" data-on-click="closeModal">${esc(t('maintenance.cancel'))}</button>
                <button type="submit" class="panel-btn primary">${esc(t('maintenance.save'))}</button>
            </div>
        </form>`;
    }

    /// Draws the form for state.key, with state.due (a due item to close) or state.editing (a check).
    function showForm() {
        const asset = state.key ? assetOf(state.key) : null;
        const c = state.editing;
        const items = c ? c.checklist : (state.due ? state.due.checklist.map(item => ({ item, done: true })) : []);
        const base = c
            ? { state: c.state, score: c.score, checkedOn: (c.checkedOn || '').slice(0, 10), operator: c.operator, area: c.area, notes: c.notes, checklist: items }
            : { state: 'ok', score: null, checkedOn: A().today(), operator: currentUserName(), area: state.from ? state.from.area : (asset ? asset.area : ''), notes: '', checklist: items };
        modal(formHtml(state.key, base));
    }

    /// A new check for a device, or with a device choice when no key is given. `opts` (from another
    /// page): {name, area, due (a due item to close), after (called once saved)}.
    function openCheckForm(key, opts) {
        const from = opts && typeof opts === 'object' && typeof opts.after === 'function' ? opts : null;
        Object.assign(state, { key: typeof key === 'string' ? key : '', due: from && from.due ? from.due : null, editing: null, from });
        showForm();
    }

    function recordForDue(dueId) {
        state.editing = null;
        state.from = null;
        state.due = page().openDue(state.key).find(d => d.id === Number(dueId)) || null;
        showForm();
    }

    function editCheck(id) {
        state.editing = state.checks.find(c => c.id === Number(id)) || null;
        state.due = null;
        state.from = null;
        if (state.editing) showForm();
    }

    function field(id) {
        const el = document.getElementById(id);
        return el ? String(el.value || '').trim() : '';
    }

    function formBody() {
        const items = [];
        const box = document.getElementById('mnt-check-checklist');
        const count = state.editing ? state.editing.checklist.length : (state.due ? state.due.checklist.length : 0);
        for (let n = 0; box && n < count; n++) {
            const el = document.getElementById('mnt-check-item-' + n);
            if (el) items.push({ item: el.getAttribute('data-item') || '', done: el.checked === true });
        }
        const score = field('mnt-check-score');
        const body = {
            // an edit keeps the check's own key (the server refuses another one)
            asset_key: state.editing ? state.editing.key : (state.key || field('mnt-check-key')), state: field('mnt-check-state'), score: score ? Number(score) : null,
            checked_on: field('mnt-check-date'), operator: field('mnt-check-operator'), area: field('mnt-check-area'),
            notes: field('mnt-check-notes'), checklist: items
        };
        if (state.due) {
            body.due_id = state.due.id;
            body.plan_kind = state.due.planKind;
        } else if (state.editing && state.editing.planKind) {
            body.plan_kind = state.editing.planKind;
        }
        return body;
    }

    async function submitCheck() {
        const body = formBody();
        const error = document.getElementById('mnt-check-error');
        if (!body.asset_key) {
            if (error) error.textContent = t('maintenance.error.bad_key');
            return;
        }
        try {
            await A().saveCheck(state.editing ? state.editing.id : null, body);
            if (typeof window.showToast === 'function') window.showToast(t('maintenance.check.saved'), 'success');
            if (state.from) {
                const after = state.from.after;
                state.from = null;
                await after();
                return;
            }
            const key = body.asset_key;
            await page().load();
            await open(key);
        } catch (err) {
            if (error) error.textContent = A().refusalText(err && err.code, 'maintenance.error.save');
        }
    }

    async function deleteCheck(id) {
        const confirmed = await window.showConfirmDialog({
            title: t('maintenance.check.delete_title'), message: t('maintenance.check.delete_message'),
            confirmText: t('maintenance.check.delete'), cancelText: t('maintenance.cancel')
        });
        if (!confirmed) return;
        try {
            await A().deleteCheck(id);
            if (typeof window.showToast === 'function') window.showToast(t('maintenance.check.deleted'), 'success');
        } catch (err) {
            if (typeof window.showToast === 'function') window.showToast(A().refusalText(err && err.code, 'maintenance.error.save'), 'error');
        }
        await page().load();
        await open(state.key);
    }

    Omnia.maintenance = Omnia.maintenance || {};
    Omnia.maintenance.panel = { state, open, openDevicePage, openCheckForm, recordForDue, editCheck, submitCheck, deleteCheck };
})(window);
