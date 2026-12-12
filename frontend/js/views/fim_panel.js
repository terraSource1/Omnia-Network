// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Sicurezza Endpoint: file integrity card of the logs view.
// GET /api/logs/fim/agents lists the enrolled agents with their watched paths (the Admin's list or
// the defaults of their system) and the size of their baseline. An Admin edits the list
// (PUT /api/logs/fim/agents/:id/paths), goes back to the defaults, or resets the baseline
// (POST /api/logs/fim/agents/:id/reset-baseline). Changes show up in the search as FIM events.
// Host names come from the PCs: escaped. Secret files (/etc/shadow...) are compared by size and
// date only, never read.
// Session 20a-net: on a Linux agent the Admin is offered the website folder (/var/www/ by default,
// editable); after a confirmation it is added to the agent's list with the same PUT.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ENDPOINT = '/api/logs/fim/agents';
    const ERROR_KEYS = {
        bad_paths: 'logs.error.bad_paths', bad_path: 'logs.error.bad_path', too_many_paths: 'logs.error.too_many_paths',
        agent_not_found: 'logs.error.agent_not_found', invalid_body: 'logs.error.invalid_body'
    };
    const OS_KEYS = { linux: 'fim.os.linux', windows: 'fim.os.windows' };
    const WEB_FOLDER = '/var/www/';

    const state = { slot: null, data: null, status: 'loading', busy: false, editing: null };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function toast(message, type) {
        if (typeof window.showToast === 'function') window.showToast(message, type, 4500);
    }

    function when(secs) {
        const n = Number(secs);
        if (!Number.isFinite(n) || n <= 0) return t('fim.never');
        return new Date(n * 1000).toLocaleString();
    }

    function args(value) {
        return esc(JSON.stringify(value));
    }

    /// The agent's own list (the editor's): without the paths its endpoint group adds.
    function ownList(a) {
        return Array.isArray(a.own_paths) ? a.own_paths : (a.paths || []);
    }

    function renderEditor(a) {
        const busy = state.busy ? 'disabled' : '';
        return `<div class="fim-editor">
            <label>${esc(t('fim.paths_label'))}
                <textarea id="fim-paths-${Number(a.id)}" rows="6" maxlength="20000" spellcheck="false" ${busy}>${esc(ownList(a).join('\n'))}</textarea>
            </label>
            <p class="logs-muted">${esc(t('fim.paths_help', { max: Number(state.data.max_paths) || 64 }))}</p>
            <div class="fim-actions">
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.fim.save" data-args="${args([a.id])}">${esc(t('fim.save'))}</button>
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.fim.useDefaults" data-args="${args([a.id])}">${esc(t('fim.use_defaults'))}</button>
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.fim.edit" data-args="${args([null])}">${esc(t('fim.cancel'))}</button>
            </div>
        </div>`;
    }

    /** `/var/www` → `/var/www/`; null when not an absolute Linux folder. */
    function webFolder(raw) {
        const path = String(raw || '').trim();
        if (!path.startsWith('/') || path.length > 260 || /[\u0000-\u001f]/.test(path)) return null;
        if (path.split('/').some(seg => seg === '.' || seg === '..')) return null;
        return path.endsWith('/') ? path : `${path}/`;
    }

    /** Whether `folder` or a folder above it is already watched. */
    function watches(paths, folder) {
        return (paths || []).some(p => {
            const w = String(p).endsWith('/') ? String(p) : `${p}/`;
            return folder.startsWith(w);
        });
    }

    function renderWebFolder(a) {
        if (!isAdmin() || a.revoked || a.os !== 'linux' || state.editing === a.id) return '';
        if (watches(a.paths, WEB_FOLDER)) {
            return `<p class="logs-muted">${esc(t('fim.web_watched', { path: WEB_FOLDER }))}</p>`;
        }
        const busy = state.busy ? 'disabled' : '';
        const max = Number(state.data && state.data.max_entries) || 2000;
        return `<div class="fim-editor fim-web">
            <h5>${esc(t('fim.web_title'))}</h5>
            <p class="logs-muted">${esc(t('fim.web_help', { max }))}</p>
            <label>${esc(t('fim.web_label', { host: a.hostname || '—' }))}
                <input type="text" id="fim-web-${Number(a.id)}" value="${esc(WEB_FOLDER)}" maxlength="260" spellcheck="false" autocomplete="off" ${busy}>
            </label>
            <div class="fim-actions">
                <button type="button" class="btn" ${busy} data-on-click="Omnia.logs.fim.watchWebFolder" data-args="${args([a.id])}">${esc(t('fim.web_watch'))}</button>
            </div>
        </div>`;
    }

    function renderAgent(a) {
        const os = OS_KEYS[a.os] ? t(OS_KEYS[a.os]) : '';
        const list = (a.paths || []).map(p => `<li>${esc(p)}</li>`).join('');
        const revoked = a.revoked ? ` <span class="logs-sev logs-sev-error">${esc(t('fim.revoked'))}</span>` : '';
        const admin = isAdmin() && !a.revoked
            ? `<div class="fim-actions">
                    <button type="button" class="btn" data-on-click="Omnia.logs.fim.edit" data-args="${args([a.id])}">${esc(t('fim.edit'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.logs.fim.resetBaseline" data-args="${args([a.id])}">${esc(t('fim.reset_baseline'))}</button>
               </div>`
            : '';
        const body = state.editing === a.id ? renderEditor(a) : `<ul class="fim-paths">${list}</ul>${admin}${renderWebFolder(a)}`;
        return `<article class="fim-agent">
            <h4>${esc(a.hostname || '—')} <span class="logs-muted">${esc(os)}</span>${revoked}</h4>
            <p class="logs-muted">${esc(t(a.custom ? 'fim.custom_list' : 'fim.default_list'))} ·
                ${esc(t('fim.baseline_files', { n: Number(a.baseline_files) || 0 }))} ·
                ${esc(t('fim.last_seen', { when: when(a.last_seen) }))}</p>
            ${body}
        </article>`;
    }

    function renderBody() {
        if (state.status === 'loading') return `<p>${esc(t('loading'))}</p>`;
        if (state.status !== 'ok' || !state.data) return `<p class="logs-warning">${esc(t('fim.load_error'))}</p>`;
        const agents = Array.isArray(state.data.agents) ? state.data.agents : [];
        if (!agents.length) return `<p class="logs-muted">${esc(t('fim.no_agents'))}</p>`;
        return agents.map(renderAgent).join('');
    }

    function render() {
        if (!state.slot) return;
        state.slot.innerHTML = `
            <section class="settings-card fim-card">
                <h3>🧾 ${esc(t('fim.title'))}</h3>
                <p class="logs-muted">${esc(t('fim.help'))}</p>
                <div aria-live="polite">${renderBody()}</div>
            </section>`;
    }

    async function load() {
        const res = await Omnia.api.get(ENDPOINT, { withStatus: true }).catch(() => null);
        state.status = res && res.ok ? 'ok' : 'error';
        state.data = res && res.ok ? res.data : null;
        render();
    }

    function edit(id) {
        state.editing = id === null ? null : Number(id);
        render();
    }

    function failure(res, fallbackKey) {
        if (res && res.status === 403) return;
        const code = res && res.data && res.data.code;
        toast(ERROR_KEYS[code] ? t(ERROR_KEYS[code]) : t(fallbackKey), 'error');
    }

    async function putPaths(id, body) {
        if (!isAdmin() || state.busy) return;
        state.busy = true;
        render();
        const res = await Omnia.api.put(`${ENDPOINT}/${Number(id)}/paths`, body, { withStatus: true }).catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            state.editing = null;
            toast(t('fim.saved'), 'success');
            await load();
            return;
        }
        failure(res, 'fim.save_error');
        render();
    }

    function save(id) {
        const area = state.slot && state.slot.querySelector(`#fim-paths-${Number(id)}`);
        const paths = String(area ? area.value : '').split('\n').map(s => s.trim()).filter(Boolean);
        return putPaths(id, { paths });
    }

    function useDefaults(id) {
        return putPaths(id, { defaults: true });
    }

    /** Adds the website folder to the agent's list after the Admin confirms it. */
    async function watchWebFolder(id) {
        if (!isAdmin() || state.busy || !state.data) return;
        const agent = (state.data.agents || []).find(a => Number(a.id) === Number(id));
        const input = state.slot && state.slot.querySelector(`#fim-web-${Number(id)}`);
        const folder = webFolder(input ? input.value : WEB_FOLDER);
        if (!agent || !folder) {
            toast(t('fim.web_bad_path'), 'error');
            return;
        }
        const ok = await window.showConfirmDialog({ message: t('fim.web_confirm', { path: folder, host: agent.hostname || '—' }) });
        if (!ok) return;
        const own = ownList(agent);
        const paths = watches(own, folder) ? own : [...own, folder];
        return putPaths(id, { paths });
    }

    async function resetBaseline(id) {
        if (!isAdmin() || state.busy) return;
        const ok = await window.showConfirmDialog({ message: t('fim.reset_confirm'), variant: 'danger' });
        if (!ok) return;
        state.busy = true;
        const res = await Omnia.api.post(`${ENDPOINT}/${Number(id)}/reset-baseline`, {}, { withStatus: true }).catch(() => null);
        state.busy = false;
        if (res && res.ok) {
            toast(t('fim.reset_done'), 'success');
            await load();
            return;
        }
        failure(res, 'fim.save_error');
        render();
    }

    function mount(slot) {
        state.slot = slot;
        state.status = 'loading';
        state.editing = null;
        render();
        load();
    }

    Omnia.logs = Omnia.logs || {};
    Omnia.logs.fim = { mount, edit, save, useDefaults, resetBaseline, watchWebFolder, webFolder, watches };
})(window);
