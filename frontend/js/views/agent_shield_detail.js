// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Agent Shield: agent detail tab. Live status and the run controls (POST agents/:id/start, stop,
// kill with confirmation, reenable), the runs with the log tail (GET agents/:id/runs and
// runs/:rid/log?tail=200, shown pre-formatted and escaped: the agent writes those lines), the
// limits and the entry command, the versions in the vault (POST versions as multipart `archive` +
// `note`, POST versions/:vid/activate with confirmation, POST verify). Egress, upstream secrets and
// tool rules are in agent_shield_policy.js, the agent's guard requests in agent_shield_guard.js.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const LOG_TAIL = 200;
    const RUNS_SHOWN = 10;
    const MAX_UPLOAD = 50 * 1024 * 1024;

    const state = {
        slot: null, agentId: null, runs: [], runsError: false, versions: [], versionsError: false,
        logRunId: null, log: null, logError: false, busy: false, uploading: false
    };

    const ui = () => Omnia.agentShield.ui;
    const L = () => Omnia.agentShield.labels;
    const esc = value => ui().esc(value);
    const view = () => Omnia.agentShield.view;

    function agent() {
        return view().agentById(state.agentId);
    }

    function isRunning(a) {
        return a && (a.status === 'running' || a.status === 'starting');
    }

    function button(action, labelKey, css, disabled) {
        return `<button type="button" class="btn as-btn-small ${esc(css || '')}" ${disabled ? 'disabled' : ''} data-on-click="Omnia.agentShield.detail.${esc(action)}">${esc(t(labelKey))}</button>`;
    }

    function headHtml(a) {
        const external = a.kind !== 'managed';
        const facts = [
            [t('agent_shield.form.kind'), ui().label(L().KIND, a.kind)],
            [t('agent_shield.form.owner'), a.owner || t('agent_shield.no_owner')],
            [t('agent_shield.form.vendor'), a.vendor || '—'],
            [t('agent_shield.form.runs_where'), a.runs_where || '—'],
            [t('agent_shield.form.review_due'), a.review_due || '—'],
            [t('agent_shield.form.data_access'), ui().ids(a.data_access).map(x => ui().label(L().DATA_ACCESS, x)).join(', ') || '—'],
            [t('agent_shield.form.permissions'), ui().ids(a.permissions).map(x => ui().label(L().PERMISSIONS, x)).join(', ') || '—']
        ];
        return `<div class="glass-panel as-panel">
            <div class="as-panel-head">
                <h3>${esc(a.name)} ${external ? '' : ui().statusBadge(a)} ${ui().riskBadge(a)} ${external ? '' : ui().integrityBadge(a)}</h3>
                <button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.inventory.edit" data-args="${esc(JSON.stringify([Number(a.id)]))}">${esc(t('agent_shield.action.edit'))}</button>
            </div>
            ${a.description ? `<p>${esc(a.description)}</p>` : ''}
            <dl class="as-facts">${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
            ${ui().reasonsList(a)}
            ${external ? `<p class="as-banner as-banner-info" role="note">${esc(t('agent_shield.detail.external_note'))}</p>` : ''}
        </div>`;
    }

    function entryList(a) {
        let list = a.entry_command;
        if (typeof list === 'string') {
            try { list = JSON.parse(list); } catch (e) { list = null; }
        }
        return Array.isArray(list) ? list.map(String) : null;
    }

    function limitsHtml(a) {
        const entry = entryList(a);
        const command = entry && entry.length ? entry.map(x => `<code>${esc(x)}</code>`).join(' ') : `<span class="as-muted">—</span>`;
        const runtime = Number(a.max_runtime_min) > 0 ? t('agent_shield.detail.minutes', { n: Number(a.max_runtime_min) }) : t('agent_shield.detail.no_runtime_limit');
        const value = x => (x === null || x === undefined || x === '' ? '—' : x);
        return `<dl class="as-facts">
            <dt>${esc(t('agent_shield.form.entry_command'))}</dt><dd>${command}</dd>
            <dt>${esc(t('agent_shield.form.mem_limit'))}</dt><dd>${esc(value(a.mem_limit_mb))}</dd>
            <dt>${esc(t('agent_shield.form.nproc_limit'))}</dt><dd>${esc(value(a.nproc_limit))}</dd>
            <dt>${esc(t('agent_shield.form.max_runtime'))}</dt><dd>${esc(a.max_runtime_min === undefined ? '—' : runtime)}</dd>
        </dl>`;
    }

    function controlsHtml(a) {
        const running = isRunning(a);
        const killed = a.status === 'killed' || !!a.killed;
        const busy = state.busy;
        const killedNote = killed ? `<p class="as-banner as-banner-warn" role="alert">${esc(t('agent_shield.detail.killed_note'))}</p>` : '';
        return `${killedNote}<div class="as-form-buttons">
            ${button('start', 'agent_shield.action.start', 'btn-primary', busy || running || killed || !a.current_version)}
            ${button('stop', 'agent_shield.action.stop', '', busy || !running)}
            ${button('kill', 'agent_shield.action.kill', 'as-btn-danger', busy || !running)}
            ${killed ? button('reenable', 'agent_shield.action.reenable', '', busy) : ''}
            ${button('verify', 'agent_shield.action.verify', '', busy || !a.current_version)}
        </div>`;
    }

    function runRow(run) {
        const id = Number(run.id);
        const rss = Number(run.peak_rss_kb);
        const stop = run.stopped_at ? ui().label(L().STOP_REASON, String(run.stop_reason || '').split(':')[0]) : t('agent_shield.detail.run_active');
        const active = state.logRunId === id ? ' as-row-selected' : '';
        return `<tr class="${esc(active)}">
            <td>#${Number(id)}</td>
            <td>${esc(ui().when(run.started_at))}<div class="as-muted">${esc(run.started_by || '')}</div></td>
            <td>${esc(ui().when(run.stopped_at) || '—')}</td>
            <td>${esc(stop)}${run.exit_code === null || run.exit_code === undefined ? '' : ` <span class="as-muted">(${esc(t('agent_shield.detail.exit_code', { code: Number(run.exit_code) }))})</span>`}</td>
            <td>${Number.isFinite(rss) && rss > 0 ? `${Number((rss / 1024).toFixed(1))} MB` : '—'}</td>
            <td><button type="button" class="btn as-btn-small" data-on-click="Omnia.agentShield.detail.showLog" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.show_log'))}</button></td>
        </tr>`;
    }

    function runsHtml() {
        if (state.runsError) return `<p class="as-muted">${esc(t('agent_shield.detail.runs_error'))}</p>`;
        if (!state.runs.length) return `<p class="as-muted">${esc(t('agent_shield.detail.no_runs'))}</p>`;
        const head = ['agent_shield.col.run', 'agent_shield.col.started', 'agent_shield.col.stopped', 'agent_shield.col.stop_reason', 'agent_shield.col.peak_memory', 'agent_shield.col.actions']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.runs.slice(0, RUNS_SHOWN).map(runRow).join('');
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    // the agent writes these lines: text only, inside <pre>, escaped
    function logLines(data) {
        if (Array.isArray(data)) return data;
        if (data && Array.isArray(data.lines)) return data.lines;
        if (data && typeof data.text === 'string') return data.text.split('\n');
        if (typeof data === 'string') return data.split('\n');
        return [];
    }

    function logHtml() {
        if (state.logRunId === null) return '';
        const title = `<h4>${esc(t('agent_shield.detail.log_title', { run: Number(state.logRunId) }))}</h4>`;
        if (state.logError) return `${title}<p class="as-muted">${esc(t('agent_shield.detail.log_error'))}</p>`;
        if (state.log === null) return `${title}<p class="as-muted">${esc(t('loading'))}</p>`;
        const lines = state.log.map(line => String(line)).join('\n');
        return `${title}<pre class="as-log" tabindex="0" aria-label="${esc(t('agent_shield.detail.log_label'))}">${lines ? esc(lines) : esc(t('agent_shield.detail.log_empty'))}</pre>`;
    }

    function versionRow(v, a) {
        const id = Number(v.id);
        const current = a.current_version && Number(a.current_version.id) === id;
        const size = Number(v.size_bytes);
        const action = current
            ? `<span class="as-badge as-int-ok">${esc(t('agent_shield.detail.version_active'))}</span>`
            : `<button type="button" class="btn as-btn-small" ${isRunning(a) ? 'disabled' : ''} data-on-click="Omnia.agentShield.detail.activate" data-args="${esc(JSON.stringify([id]))}">${esc(t('agent_shield.action.activate'))}</button>`;
        return `<tr>
            <td>v${Number(v.version_no)}</td>
            <td>${esc(ui().when(v.created_at))}<div class="as-muted">${esc(v.created_by || '')}</div></td>
            <td>${Number.isFinite(size) ? `${Number((size / 1048576).toFixed(2))} MB` : '—'}${v.file_count === undefined ? '' : ` · ${esc(t('agent_shield.detail.files', { n: Number(v.file_count) }))}`}</td>
            <td>${esc(v.note || '')}${v.manifest_sha256 ? `<div class="as-muted as-mono" title="${esc(v.manifest_sha256)}">${esc(String(v.manifest_sha256).slice(0, 16))}…</div>` : ''}</td>
            <td>${action}</td>
        </tr>`;
    }

    function versionsHtml(a) {
        if (state.versionsError) return `<p class="as-muted">${esc(t('agent_shield.detail.versions_error'))}</p>`;
        if (!state.versions.length) return `<p class="as-muted">${esc(t('agent_shield.no_version'))}</p>`;
        const head = ['agent_shield.col.version', 'agent_shield.col.uploaded', 'agent_shield.col.size', 'agent_shield.col.note', 'agent_shield.col.actions']
            .map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const rows = state.versions.map(v => versionRow(v, a)).join('');
        return `<div class="as-table-wrap"><table class="as-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
    }

    function uploadHtml() {
        return `<form class="as-upload" data-on-submit="Omnia.agentShield.detail.upload" data-prevent="1" autocomplete="off">
            <label><span>${esc(t('agent_shield.detail.archive'))}</span><input type="file" id="as-d-archive" accept=".zip,application/zip" required></label>
            <label><span>${esc(t('agent_shield.col.note'))}</span><input type="text" id="as-d-note" maxlength="200"></label>
            <button type="submit" id="as-d-upload" class="btn" ${state.uploading ? 'disabled' : ''}>${esc(t('agent_shield.action.upload'))}</button>
            <p class="as-muted">${esc(t('agent_shield.detail.archive_help'))}</p>
        </form>`;
    }

    function render() {
        const a = agent();
        if (!state.slot) return;
        if (!a) {
            state.slot.innerHTML = `<p class="as-muted">${esc(t('agent_shield.detail.none'))}</p>`;
            return;
        }
        const managed = a.kind === 'managed';
        state.slot.innerHTML = `
            <div id="as-d-head">${headHtml(a)}</div>
            ${managed ? `
            <div class="glass-panel as-panel">
                <h3>${esc(t('agent_shield.detail.run_title'))}</h3>
                <div id="as-d-controls">${controlsHtml(a)}</div>
                <div id="as-d-limits">${limitsHtml(a)}</div>
                <div id="as-d-runs" aria-live="polite">${runsHtml()}</div>
                <div id="as-d-log">${logHtml()}</div>
            </div>
            <div class="glass-panel as-panel">
                <h3>${esc(t('agent_shield.detail.versions_title'))}</h3>
                ${uploadHtml()}
                <div id="as-d-versions">${versionsHtml(a)}</div>
            </div>
            <div id="as-d-policy"></div>
            <div id="as-d-guard"></div>` : ''}`;
        if (!managed) return;
        if (Omnia.agentShield.policy) Omnia.agentShield.policy.mount(state.slot.querySelector('#as-d-policy'), Number(a.id));
        if (Omnia.agentShield.guard) Omnia.agentShield.guard.mountAgent(state.slot.querySelector('#as-d-guard'), Number(a.id));
    }

    function renderData() {
        const a = agent();
        const slot = state.slot;
        if (!a || !slot || !slot.querySelector('#as-d-head')) return render();
        const parts = { '#as-d-head': headHtml(a) };
        if (a.kind === 'managed') {
            Object.assign(parts, { '#as-d-controls': controlsHtml(a), '#as-d-limits': limitsHtml(a), '#as-d-runs': runsHtml(), '#as-d-log': logHtml(), '#as-d-versions': versionsHtml(a) });
        }
        for (const [sel, html] of Object.entries(parts)) {
            const el = slot.querySelector(sel);
            if (el) el.innerHTML = html;
        }
    }

    async function loadRuns() {
        try {
            state.runs = ui().listOf(await Omnia.api.get(`/api/agent-shield/agents/${Number(state.agentId)}/runs`), 'runs')
                .slice().sort((x, y) => Number(y.id) - Number(x.id));
            state.runsError = false;
        } catch (e) {
            console.debug('Agent Shield runs not loaded', e);
            state.runsError = true;
        }
        if (state.logRunId === null && state.runs.length) state.logRunId = Number(state.runs[0].id);
    }

    async function loadVersions() {
        try {
            state.versions = ui().listOf(await Omnia.api.get(`/api/agent-shield/agents/${Number(state.agentId)}/versions`), 'versions')
                .slice().sort((x, y) => Number(y.version_no) - Number(x.version_no));
            state.versionsError = false;
        } catch (e) {
            console.debug('Agent Shield versions not loaded', e);
            state.versionsError = true;
        }
    }

    async function loadLog() {
        if (state.logRunId === null) return;
        try {
            state.log = logLines(await Omnia.api.get(`/api/agent-shield/agents/${Number(state.agentId)}/runs/${Number(state.logRunId)}/log?tail=${LOG_TAIL}`));
            state.logError = false;
        } catch (e) {
            console.debug('Agent Shield log not loaded', e);
            state.logError = true;
        }
    }

    async function loadAll() {
        const a = agent();
        if (!a || a.kind !== 'managed') return;
        await Promise.all([loadRuns(), loadVersions()]);
        await loadLog();
    }

    async function mount(slot) {
        const a = view().selected();
        state.slot = slot;
        if (!a || Number(a.id) !== state.agentId) {
            Object.assign(state, { agentId: a ? Number(a.id) : null, runs: [], versions: [], logRunId: null, log: null, logError: false });
        }
        render();
        await loadAll();
        if (state.slot === slot) renderData();
    }

    // the poll: status, runs and the log of a live run; the versions only change by an Admin
    async function refresh() {
        const a = agent();
        if (!a) return;
        if (a.kind === 'managed') {
            await loadRuns();
            const latest = state.runs[0];
            if (latest && Number(latest.id) === state.logRunId && !latest.stopped_at) await loadLog();
        }
        renderData();
        if (Omnia.agentShield.guard) await Omnia.agentShield.guard.refreshAgent();
    }

    async function act(path, okKey) {
        if (state.busy) return;
        state.busy = true;
        renderData();
        try {
            await Omnia.api.post(path, {});
            ui().toast(t(okKey), 'success');
        } catch (e) {
            console.debug('Agent Shield action failed', path, e);
            ui().toast(ui().errorText(e), 'error');
        }
        state.busy = false;
        await view().reload();
        await loadAll();
        renderData();
    }

    async function start() {
        state.logRunId = null;
        state.log = null;
        await act(`/api/agent-shield/agents/${Number(state.agentId)}/start`, 'agent_shield.done.started');
    }

    async function stop() {
        await act(`/api/agent-shield/agents/${Number(state.agentId)}/stop`, 'agent_shield.done.stopped');
    }

    async function kill() {
        const a = agent();
        if (!a) return;
        const ok = await ui().confirmDanger('agent_shield.kill.confirm_title', t('agent_shield.kill.confirm_text', { name: String(a.name || '') }), 'agent_shield.action.kill');
        if (ok) await act(`/api/agent-shield/agents/${Number(state.agentId)}/kill`, 'agent_shield.done.killed');
    }

    async function reenable() {
        await act(`/api/agent-shield/agents/${Number(state.agentId)}/reenable`, 'agent_shield.done.reenabled');
    }

    async function verify() {
        if (state.busy) return;
        state.busy = true;
        renderData();
        try {
            const res = await Omnia.api.post(`/api/agent-shield/agents/${Number(state.agentId)}/verify`, {});
            const failed = res && (res.ok === false || res.integrity === 'failed' || res.intact === false);
            ui().toast(t(failed ? 'agent_shield.done.verify_failed' : 'agent_shield.done.verify_ok'), failed ? 'error' : 'success');
        } catch (e) {
            console.debug('Agent Shield verify failed', e);
            ui().toast(ui().errorText(e), 'error');
        }
        state.busy = false;
        await view().reload();
    }

    async function activate(versionId) {
        const v = state.versions.find(x => Number(x.id) === Number(versionId));
        if (!v) return;
        const ok = await ui().confirmDanger('agent_shield.activate.confirm_title', t('agent_shield.activate.confirm_text', { version: Number(v.version_no) }), 'agent_shield.action.activate');
        if (ok) await act(`/api/agent-shield/agents/${Number(state.agentId)}/versions/${Number(versionId)}/activate`, 'agent_shield.done.activated');
    }

    async function showLog(runId) {
        state.logRunId = Number(runId);
        state.log = null;
        renderData();
        await loadLog();
        renderData();
    }

    async function upload() {
        if (state.uploading || !state.slot) return;
        const input = state.slot.querySelector('#as-d-archive');
        const file = input && input.files && input.files[0];
        if (!file) return;
        if (!/\.zip$/i.test(file.name) || file.size > MAX_UPLOAD) {
            ui().toast(t(file.size > MAX_UPLOAD ? 'agent_shield.error.archive_too_large' : 'agent_shield.error.archive_invalid'), 'error');
            return;
        }
        const form = new FormData();
        form.append('archive', file);
        const note = state.slot.querySelector('#as-d-note');
        if (note && note.value.trim()) form.append('note', note.value.trim());
        state.uploading = true;
        const btn = state.slot.querySelector('#as-d-upload');
        if (btn) btn.disabled = true;
        try {
            await Omnia.api.post(`/api/agent-shield/agents/${Number(state.agentId)}/versions`, form);
            ui().toast(t('agent_shield.done.uploaded'), 'success');
            if (input) input.value = '';
            if (note) note.value = '';
        } catch (e) {
            console.debug('Agent Shield upload failed', e);
            ui().toast(ui().errorText(e, 'agent_shield.error.upload_failed'), 'error');
        }
        state.uploading = false;
        if (btn) btn.disabled = false;
        await view().reload();
        await loadVersions();
        renderData();
    }

    Omnia.agentShield = Omnia.agentShield || {};
    Omnia.agentShield.detail = { mount, refresh, start, stop, kill, reenable, verify, activate, showLog, upload };
})(window);
