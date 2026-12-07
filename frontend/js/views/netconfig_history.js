// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Network configurations: the history of one device in the "Network configurations" view
// (netconfig_view.js gives it #nc-history-slot through mountInto; Admin only).
//   GET /api/netconfig/devices/:id/versions -> [{id, taken_at, sha256, size, lines_added, lines_removed}]
//   GET /api/netconfig/versions/:vid -> {id, device_id, taken_at, content}
//   GET /api/netconfig/versions/:vid/diff?against=<vid|previous> -> {from, to, unified, added, removed}
//   GET /api/netconfig/versions/:vid/download (the file as the device sent it)
// A configuration is written by the device (descriptions, banners, names): its text never goes through
// innerHTML. Each line is a DOM node filled with textContent; the version list uses escaped templates.
// Long texts are drawn in chunks with a "show more" button so a 100 000-line config cannot freeze the
// page; the download button always gives the whole file.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const VIEW_CHUNK = 3000;
    const DIFF_CHUNK = 2000;
    const HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

    const state = { slot: null, deviceId: null, versions: [], loaded: false, request: 0 };

    const ui = () => Omnia.netconfig.ui;
    const esc = value => ui().esc(value);
    const view = () => Omnia.netconfig.view;

    function node(tag, cls, text) {
        const el = document.createElement(tag);
        if (cls) el.className = cls;
        if (text !== undefined && text !== null) el.textContent = String(text);
        return el;
    }

    function output() {
        return state.slot ? state.slot.querySelector('#nc-hist-output') : null;
    }

    function versionById(id) {
        const n = Number(id);
        return state.versions.find(v => Number(v.id) === n) || null;
    }

    // a version id or object from the server -> its date, else "#id"
    function versionLabel(ref) {
        const v = ref && typeof ref === 'object' ? ref : versionById(ref);
        if (v && v.taken_at) return ui().when(v.taken_at);
        const id = Number(ref && typeof ref === 'object' ? ref.id : ref);
        return Number.isSafeInteger(id) && id > 0 ? `#${id}` : '—';
    }

    function sizeText(bytes) {
        const n = Number(bytes) || 0;
        return n < 1024 ? t('netconfig.history.bytes', { n }) : t('netconfig.history.kib', { n: (n / 1024).toFixed(1) });
    }

    // ---------- versions list ----------

    function versionRow(v, index) {
        const id = Number(v.id);
        const args = esc(JSON.stringify([id]));
        const oldest = index === state.versions.length - 1;
        const sha = String(v.sha256 || '');
        return `<tr>
            <td>${esc(ui().when(v.taken_at))}</td>
            <td>${esc(sizeText(v.size))}</td>
            <td><span class="nc-added">+${Number(v.lines_added) || 0}</span> <span class="nc-removed">−${Number(v.lines_removed) || 0}</span></td>
            <td><code title="${esc(sha)}">${esc(sha.slice(0, 12))}</code></td>
            <td><div class="nc-actions">
                <button type="button" class="btn" data-on-click="Omnia.netconfig.history.showVersion" data-args="${args}">${esc(t('netconfig.history.view'))}</button>
                <button type="button" class="btn" ${oldest ? 'disabled' : ''} data-on-click="Omnia.netconfig.history.diffPrevious" data-args="${args}">${esc(t('netconfig.history.diff_previous'))}</button>
                <button type="button" class="btn" data-on-click="Omnia.netconfig.history.download" data-args="${args}">${esc(t('netconfig.history.download'))}</button>
            </div></td>
        </tr>`;
    }

    function versionOptions(selected) {
        return state.versions.map(v => `<option value="${Number(v.id)}"${Number(v.id) === selected ? ' selected' : ''}>${esc(ui().when(v.taken_at))}</option>`).join('');
    }

    function listHtml() {
        if (!state.loaded) return `<p class="vuln-muted">${esc(t('loading'))}</p>`;
        if (!state.versions.length) return `<p class="vuln-muted">${esc(t('netconfig.history.empty'))}</p>`;
        const head = ['netconfig.history.col.taken_at', 'netconfig.history.col.size', 'netconfig.history.col.changes',
            'netconfig.history.col.sha256', 'netconfig.col.actions'].map(k => `<th scope="col">${esc(t(k))}</th>`).join('');
        const newest = Number(state.versions[0].id);
        const second = state.versions.length > 1 ? Number(state.versions[1].id) : newest;
        const compare = state.versions.length > 1
            ? `<div class="nc-compare">
                <label for="nc-hist-from">${esc(t('netconfig.history.compare_from'))} <select id="nc-hist-from">${versionOptions(second)}</select></label>
                <label for="nc-hist-to">${esc(t('netconfig.history.compare_to'))} <select id="nc-hist-to">${versionOptions(newest)}</select></label>
                <button type="button" class="btn" data-on-click="Omnia.netconfig.history.compare">${esc(t('netconfig.history.compare'))}</button>
            </div>`
            : '';
        return `${compare}<div class="vuln-table-wrap"><table class="vuln-table nc-table"><thead><tr>${head}</tr></thead>
            <tbody>${state.versions.map(versionRow).join('')}</tbody></table></div>`;
    }

    function render() {
        if (!state.slot) return;
        if (state.deviceId === null) {
            state.slot.innerHTML = '';
            return;
        }
        const device = view().deviceById(state.deviceId) || {};
        state.slot.innerHTML = `<div class="workspace-panel nc-history">
            <div class="nc-history-head">
                <h3>${esc(t('netconfig.history.title', { name: String(device.name || device.address || '') }))}</h3>
                <button type="button" class="btn" data-on-click="Omnia.netconfig.history.close">${esc(t('netconfig.history.close'))}</button>
            </div>
            <div id="nc-hist-list">${listHtml()}</div>
            <div id="nc-hist-output" class="nc-output" aria-live="polite"></div>
        </div>`;
    }

    async function open(id) {
        const n = Number(id);
        if (!ui().isAdmin() || !view().deviceById(n)) return;
        state.deviceId = n;
        state.versions = [];
        state.loaded = false;
        const request = ++state.request;
        render();
        try {
            const res = await Omnia.api.get(`/api/netconfig/devices/${n}/versions`, { withStatus: true });
            if (request !== state.request) return;
            const data = res && res.ok ? res.data : null;
            const list = Array.isArray(data) ? data : (data && Array.isArray(data.versions) ? data.versions : []);
            // newest first: version ids grow with time
            state.versions = list.slice().sort((a, b) => Number(b.id) - Number(a.id));
            if (!res.ok && res.status !== 403) ui().toast(t('netconfig.history.load_error'), 'error');
        } catch (e) {
            console.debug('Network config versions not loaded', e);
            if (request === state.request) ui().toast(t('netconfig.history.load_error'), 'error');
        }
        if (request !== state.request) return;
        state.loaded = true;
        render();
        if (state.slot && typeof state.slot.scrollIntoView === 'function') state.slot.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function close() {
        state.deviceId = null;
        state.versions = [];
        state.request++;
        render();
    }

    function closeFor(id) {
        if (state.deviceId === Number(id)) close();
    }

    // ---------- output: header + lines drawn in chunks ----------

    // clears the output and writes its header; returns the body to fill, or null
    function startOutput(title, summary, downloadId) {
        const out = output();
        if (!out) return null;
        out.replaceChildren();
        const head = node('div', 'nc-output-head');
        head.appendChild(node('h4', '', title));
        if (summary) head.appendChild(node('span', 'vuln-muted', summary));
        if (downloadId) {
            const btn = node('button', 'btn', t('netconfig.history.download'));
            btn.type = 'button';
            btn.addEventListener('click', () => download(downloadId));
            head.appendChild(btn);
        }
        out.appendChild(head);
        const body = node('div', 'nc-output-body');
        out.appendChild(body);
        return body;
    }

    // draws items[from..from+chunk) with drawOne, then a "show more" button for the rest;
    // shownOf(end) gives how many lines are on screen after `end` items (default: end)
    function drawChunked(body, items, chunk, drawOne, from, shownOf) {
        const end = Math.min(items.length, from + chunk);
        const frag = document.createDocumentFragment();
        for (let i = from; i < end; i++) frag.appendChild(drawOne(items[i]));
        body.appendChild(frag);
        if (end >= items.length) return;
        const count = shownOf || (n => n);
        const more = node('button', 'btn nc-more', t('netconfig.history.show_more', { shown: count(end), total: count(items.length) }));
        more.type = 'button';
        more.addEventListener('click', () => {
            more.remove();
            drawChunked(body, items, chunk, drawOne, end, shownOf);
        });
        body.parentNode.appendChild(more);
    }

    function messageOutput(text) {
        const body = startOutput('', '', null);
        if (body) body.appendChild(node('p', 'vuln-banner vuln-banner-warn', text));
    }

    async function showVersion(vid) {
        const id = Number(vid);
        if (!ui().isAdmin() || !versionById(id)) return;
        const request = ++state.request;
        try {
            const res = await Omnia.api.get(`/api/netconfig/versions/${id}`, { withStatus: true });
            if (request !== state.request) return;
            if (!res.ok) {
                if (res.status !== 403) messageOutput(t('netconfig.history.load_error'));
                return;
            }
            const content = String(res.data && res.data.content !== undefined && res.data.content !== null ? res.data.content : '');
            const lines = content.split('\n');
            const body = startOutput(t('netconfig.history.version_title', { when: versionLabel(id) }),
                t('netconfig.history.lines', { n: lines.length }), id);
            if (!body) return;
            const pre = node('pre', 'nc-config');
            body.appendChild(pre);
            // each chunk of lines is one text node: fast, and never parsed as HTML
            const chunks = [];
            for (let i = 0; i < lines.length; i += VIEW_CHUNK) chunks.push(lines.slice(i, i + VIEW_CHUNK).join('\n') + '\n');
            drawChunked(pre, chunks, 1, text => document.createTextNode(text), 0, n => Math.min(lines.length, n * VIEW_CHUNK));
        } catch (e) {
            console.debug('Network config version not loaded', e);
            if (request === state.request) messageOutput(t('netconfig.history.load_error'));
        }
    }

    // unified diff -> rows {kind: add|del|ctx|hunk|note, old, new, text}
    function parseUnified(unified) {
        const rows = [];
        let oldNo = 0;
        let newNo = 0;
        let inHunk = false;
        for (const line of String(unified || '').split('\n')) {
            const hunk = HUNK.exec(line);
            if (hunk) {
                oldNo = Number(hunk[1]);
                newNo = Number(hunk[2]);
                inHunk = true;
                rows.push({ kind: 'hunk', old: '', new: '', text: line });
            } else if (!inHunk) {
                continue;
            } else if (line.startsWith('+')) {
                rows.push({ kind: 'add', old: '', new: newNo++, text: line.slice(1) });
            } else if (line.startsWith('-')) {
                rows.push({ kind: 'del', old: oldNo++, new: '', text: line.slice(1) });
            } else if (line.startsWith(' ')) {
                rows.push({ kind: 'ctx', old: oldNo++, new: newNo++, text: line.slice(1) });
            } else if (line.startsWith('\\')) {
                rows.push({ kind: 'note', old: '', new: '', text: line });
            }
        }
        return rows;
    }

    const SIGN = { add: '+', del: '−', ctx: ' ', hunk: '', note: '' };

    function diffRow(r) {
        const row = node('div', `nc-diff-row nc-diff-${r.kind}`);
        row.appendChild(node('span', 'nc-ln', r.old));
        row.appendChild(node('span', 'nc-ln', r.new));
        row.appendChild(node('span', 'nc-diff-sign', SIGN[r.kind]));
        row.appendChild(node('span', 'nc-diff-text', r.text));
        return row;
    }

    // the differences of version vid against another version id, or 'previous'
    async function showDiff(vid, against) {
        const id = Number(vid);
        const other = against === 'previous' ? 'previous' : Number(against);
        if (!ui().isAdmin() || !versionById(id) || (other !== 'previous' && !versionById(other))) return;
        const request = ++state.request;
        try {
            const res = await Omnia.api.get(`/api/netconfig/versions/${id}/diff?against=${encodeURIComponent(other)}`, { withStatus: true });
            if (request !== state.request) return;
            if (!res.ok) {
                if (res.status !== 403) messageOutput(ui().refusalText(res.data, t('netconfig.history.diff_error')));
                return;
            }
            const d = res.data || {};
            const rows = parseUnified(d.unified);
            const body = startOutput(t('netconfig.history.diff_title', { from: versionLabel(d.from), to: versionLabel(d.to !== undefined ? d.to : id) }),
                t('netconfig.history.diff_summary', { added: Number(d.added) || 0, removed: Number(d.removed) || 0 }), null);
            if (!body) return;
            if (!rows.length) {
                body.appendChild(node('p', 'vuln-muted', t('netconfig.history.no_changes')));
                return;
            }
            const table = node('div', 'nc-diff');
            body.appendChild(table);
            drawChunked(table, rows, DIFF_CHUNK, diffRow, 0);
        } catch (e) {
            console.debug('Network config diff not loaded', e);
            if (request === state.request) messageOutput(t('netconfig.history.diff_error'));
        }
    }

    function diffPrevious(vid) {
        return showDiff(vid, 'previous');
    }

    function compare() {
        if (!state.slot) return undefined;
        const from = Number((state.slot.querySelector('#nc-hist-from') || {}).value);
        const to = Number((state.slot.querySelector('#nc-hist-to') || {}).value);
        if (!versionById(from) || !versionById(to)) return undefined;
        if (from === to) {
            ui().toast(t('netconfig.history.same_version'), 'warning');
            return undefined;
        }
        return showDiff(to, from);
    }

    // a file name made only of safe characters
    function fileName(id) {
        const device = view().deviceById(state.deviceId) || {};
        const base = String(device.name || device.address || 'device').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 60) || 'device';
        return `${base}_config_${Number(id)}.txt`;
    }

    async function download(vid) {
        const id = Number(vid);
        if (!ui().isAdmin() || !versionById(id)) return;
        try {
            const res = await Omnia.api.raw(`/api/netconfig/versions/${id}/download`);
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const url = URL.createObjectURL(await res.blob());
            const link = document.createElement('a');
            link.href = url;
            link.download = fileName(id);
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 10000);
        } catch (e) {
            console.debug('Network config version not downloaded', e);
            ui().toast(t('netconfig.history.download_error'), 'error');
        }
    }

    // the view gives its #nc-history-slot each time it renders: a new slot starts closed
    function mountInto(slot) {
        state.slot = slot || null;
        state.deviceId = null;
        state.versions = [];
        state.loaded = false;
        state.request++;
    }

    Omnia.netconfig = Omnia.netconfig || {};
    Omnia.netconfig.history = {
        open, close, closeFor, showVersion, showDiff, diffPrevious, compare, download, mountInto, parseUnified
    };
})(window);
