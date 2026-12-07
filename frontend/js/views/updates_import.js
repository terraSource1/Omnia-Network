// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19g): the actions of the "Import from file" section of Settings → "Updates"
// (renderers: updates_import_panels.js). Admin only, like every /api/updates/ route.
//   POST /api/updates/import            a new version (omnia-update-<version>-<platform>.tar), then the
//                                       usual Install step of updates_view.js
//   POST /api/updates/rules/import      the malware rules (omnia-rules-<YYYY.MM>.tar)
//   POST /api/vuln/import/:feed[/meta]  an official vulnerability list (and, for NVD, its .meta file)
//   POST /api/updates/packs/import      a customisation pack; GET /api/updates/packs, DELETE …/:pack_id
//   GET  /api/updates/packs/installation-key  the public key and fingerprint to send to TerraSource
// Uploads are XMLHttpRequest with a raw body (application/octet-stream): the browser streams the file
// from disk and reports the upload progress; the server checks everything and deletes the upload.
// Nothing is requested when the page opens: the pack list, the feed dates and the key load when their
// part is opened (the key only on "Show installation key", since asking for it creates it).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    // the server's cap for a pack (part C): refused here before sending 10 MiB for nothing
    const PACK_MAX_BYTES = 10 * 1024 * 1024;
    const FEED_IDS = ['kev', 'nvd_modified', 'nvd_year', 'osv_almalinux', 'osv_rocky', 'osv_alpine'];
    const NVD_FEEDS = ['nvd_modified', 'nvd_year'];
    const SLOTS = ['app', 'rules', 'pack', ...FEED_IDS.map(f => `vuln_${f}`), ...NVD_FEEDS.map(f => `meta_${f}`)];
    const PATHS = { app: '/api/updates/import', rules: '/api/updates/rules/import', pack: '/api/updates/packs/import' };

    const fresh = () => ({
        open: { app: false, rules: false, vuln: false, packs: false },
        files: {}, uploading: '', percent: 0, phase: '',
        importedVersion: '', rulesVersion: '', vulnResults: {}, vuln: null,
        packs: null, packsError: false, removing: false, key: null, keyError: false
    });
    let state = fresh();

    const ui = () => Omnia.updates.ui;
    const esc = value => ui().esc(value);
    const has = (list, id) => list.indexOf(id) >= 0;

    function refresh() {
        if (Omnia.updates.view && Omnia.updates.view.refresh) Omnia.updates.view.refresh();
    }

    function reset() {
        state = fresh();
    }

    // ------------------------------------------------------------------ upload

    function parse(text) {
        try {
            const data = JSON.parse(text || '{}');
            return data && typeof data === 'object' ? data : {};
        } catch (e) {
            return {};
        }
    }

    // POST the file as the raw body; resolves { ok, status, data } for every HTTP answer, rejects when
    // the server could not be reached or the upload was interrupted
    function send(path, file, onProgress) {
        return new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', path);
            xhr.setRequestHeader('Content-Type', 'application/octet-stream');
            xhr.upload.addEventListener('progress', e => {
                if (e.lengthComputable && e.total > 0) onProgress(Math.min(100, Math.floor((e.loaded * 100) / e.total)));
            });
            xhr.addEventListener('load', () => {
                if (xhr.status === 401 && xhr.getResponseHeader('X-Omnia-Session') === 'expired' && Omnia.api.expireSession) {
                    Omnia.api.expireSession();
                }
                resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, data: parse(xhr.responseText) });
            });
            xhr.addEventListener('error', () => reject(new Error('upload_failed')));
            xhr.addEventListener('abort', () => reject(new Error('upload_aborted')));
            xhr.send(file);
        });
    }

    // the progress text is updated in place: no full redraw for every event
    function progress(percent) {
        state.percent = percent;
        if (percent >= 100) state.phase = 'checking';
        const root = Omnia.updates.view.snapshot().root;
        const bar = root && root.querySelector('#updates-import-progress');
        const text = root && root.querySelector('#updates-import-progress-text');
        if (bar) bar.value = percent;
        if (text) {
            text.textContent = state.phase === 'checking'
                ? t('updates.import.checking') : t('updates.import.uploading', { percent });
        }
    }

    function refusal(res) {
        if (res.status === 403) return t('permission_denied_action');
        // a body over the route's limit may be cut before any JSON answer
        if (res.status === 413 && !(res.data && res.data.detail)) return ui().errorText('too_large');
        return ui().refusalText(res.data);
    }

    // one upload at a time; returns the answer, or null when it failed (the reason was shown)
    async function sendFile(path, file) {
        state.percent = 0;
        state.phase = '';
        refresh();
        let res;
        try {
            res = await send(path, file, progress);
        } catch (e) {
            console.debug('Upload failed', e);
            ui().toast(t('updates.import.network_error'), 'error');
            return null;
        }
        if (!res.ok) {
            ui().toast(refusal(res), 'error');
            return null;
        }
        return res;
    }

    async function uploadApp() {
        const res = await sendFile(PATHS.app, state.files.app);
        if (!res) return false;
        state.importedVersion = typeof res.data.version === 'string' ? res.data.version : '';
        ui().toast(t('updates.toast.ready', { version: state.importedVersion }));
        return true;
    }

    async function uploadRules() {
        const res = await sendFile(PATHS.rules, state.files.rules);
        if (!res) return false;
        state.rulesVersion = typeof res.data.version === 'string' ? res.data.version : '';
        ui().toast(t('updates.import.rules.done', { version: state.rulesVersion }));
        return true;
    }

    async function uploadPack() {
        const file = state.files.pack;
        if (Number(file.size) > PACK_MAX_BYTES) {
            ui().toast(ui().errorText('too_large'), 'error');
            return false;
        }
        const res = await sendFile(PATHS.pack, file);
        if (!res) return false;
        ui().toast(t('updates.import.packs.done', { pack: String(res.data.pack_id || ''), version: String(res.data.version || '') }));
        await loadPacks();
        return true;
    }

    // NVD: the .meta file first (when chosen), so the server can check the list's SHA-256
    async function uploadFeed(feed) {
        const meta = state.files[`meta_${feed}`];
        if (meta && has(NVD_FEEDS, feed)) {
            const stored = await sendFile(`/api/vuln/import/${encodeURIComponent(feed)}/meta`, meta);
            if (!stored) return false;
        }
        const res = await sendFile(`/api/vuln/import/${encodeURIComponent(feed)}`, state.files[`vuln_${feed}`]);
        if (!res) return false;
        state.vulnResults[feed] = { records: Number(res.data.records) || 0, verified: res.data.verified === true };
        ui().toast(t('updates.import.vuln.done', { records: Number(res.data.records) || 0 }));
        if (has(NVD_FEEDS, feed) && res.data.verified !== true) ui().toast(t('updates.import.vuln.not_verified'), 'warning');
        await loadVulnStatus();
        delete state.files[`meta_${feed}`];
        return true;
    }

    async function upload(slot) {
        if (state.uploading || !has(['app', 'rules', 'pack', ...FEED_IDS.map(f => `vuln_${f}`)], slot) || !state.files[slot]) return;
        state.uploading = slot;
        let done = false;
        try {
            if (slot === 'app') done = await uploadApp();
            else if (slot === 'rules') done = await uploadRules();
            else if (slot === 'pack') done = await uploadPack();
            else done = await uploadFeed(slot.slice('vuln_'.length));
        } catch (e) {
            console.debug('Import failed', e);
            ui().toast(t('updates.error.generic'), 'error');
        }
        state.uploading = '';
        state.phase = '';
        if (done) delete state.files[slot];
        // a new version or new rules change the status, the rules panel and the history
        if (done && (slot === 'app' || slot === 'rules') && Omnia.updates.view.reload) await Omnia.updates.view.reload();
        else refresh();
    }

    function pick(slot, el) {
        if (!has(SLOTS, slot) || state.uploading) return;
        const file = el && el.files && el.files[0];
        if (file) state.files[slot] = file;
        else delete state.files[slot];
        refresh();
    }

    function installImported() {
        if (!state.importedVersion || state.uploading) return undefined;
        return Omnia.updates.view.install(state.importedVersion);
    }

    // ------------------------------------------------------------------ parts that load on opening

    async function loadPacks() {
        try {
            const res = await ui().request('GET', '/api/updates/packs');
            state.packsError = !res.ok || !Array.isArray(res.data.packs);
            state.packs = state.packsError ? null : res.data.packs.filter(p => p && typeof p === 'object');
        } catch (e) {
            state.packsError = true;
            state.packs = null;
        }
    }

    // seconds since the epoch or an ISO date, as milliseconds (0 when unreadable)
    function millis(value) {
        const n = Number(value);
        const ms = Number.isFinite(n) && n > 0 ? n * 1000 : Date.parse(String(value));
        return Number.isFinite(ms) ? ms : 0;
    }

    // the date of the last import by hand of each list (GET /api/vuln/status, sources[].manual_import_at);
    // the NVD years count as one row
    async function loadVulnStatus() {
        const dates = {};
        try {
            const res = await ui().request('GET', '/api/vuln/status');
            const sources = res.ok && Array.isArray(res.data.sources) ? res.data.sources : [];
            for (const src of sources) {
                if (!src || !src.manual_import_at) continue;
                const id = /^nvd_\d{4}$/.test(String(src.id)) ? 'nvd_year' : String(src.id);
                if (!has(FEED_IDS, id)) continue;
                if (!dates[id] || millis(src.manual_import_at) > millis(dates[id])) dates[id] = src.manual_import_at;
            }
        } catch (e) {
            console.debug('Vulnerability status not loaded', e);
        }
        state.vuln = dates;
    }

    async function toggle(id) {
        if (!has(Omnia.updates.importPanels.PARTS, id)) return;
        state.open[id] = !state.open[id];
        refresh();
        if (!state.open[id]) return;
        if (id === 'packs' && state.packs === null) await loadPacks();
        else if (id === 'vuln' && state.vuln === null) await loadVulnStatus();
        else return;
        refresh();
    }

    // ------------------------------------------------------------------ packs and installation key

    function confirmRemove(pack) {
        const contents = (Array.isArray(pack.contents) ? pack.contents : []).map(c => `<li><code>${esc(c)}</code></li>`).join('');
        return window.showConfirmDialog({
            title: t('updates.import.packs.confirm_title', { pack: String(pack.label || pack.pack_id) }),
            message: t('updates.import.packs.confirm_message'),
            detailsHtml: contents ? `<ul class="updates-confirm-list">${contents}</ul>` : '',
            confirmText: t('updates.import.packs.confirm_button'),
            variant: 'danger',
            icon: '🗑️'
        });
    }

    async function removePack(index) {
        const pack = Array.isArray(state.packs) ? state.packs[Number(index)] : null;
        if (!pack || typeof pack.pack_id !== 'string' || state.removing || state.uploading) return;
        if (typeof window.showConfirmDialog !== 'function' || !(await confirmRemove(pack))) return;
        state.removing = true;
        refresh();
        try {
            const res = await ui().request('DELETE', `/api/updates/packs/${encodeURIComponent(pack.pack_id)}`);
            if (res.ok) ui().toast(t('updates.import.packs.removed'));
            else ui().toast(refusal(res), 'error');
            await loadPacks();
        } catch (e) {
            console.debug('Pack not removed', e);
            ui().toast(t('updates.error.generic'), 'error');
        }
        state.removing = false;
        refresh();
    }

    async function loadKey() {
        try {
            const res = await ui().request('GET', '/api/updates/packs/installation-key');
            const ok = res.ok && typeof res.data.public_key === 'string' && typeof res.data.fingerprint === 'string';
            state.key = ok ? { public_key: res.data.public_key, fingerprint: res.data.fingerprint } : null;
            state.keyError = !ok;
        } catch (e) {
            state.key = null;
            state.keyError = true;
        }
        refresh();
    }

    async function copyKey() {
        if (!state.key) return;
        try {
            await navigator.clipboard.writeText(state.key.public_key);
            ui().toast(t('updates.import.key.copied'));
        } catch (e) {
            ui().toast(t('updates.import.key.copy_failed'), 'error');
        }
    }

    function html(status) {
        return Omnia.updates.importPanels.section(state, status || {});
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.importer = {
        html, reset, toggle, pick, upload, installImported, removePack, loadKey, copyKey,
        snapshot: () => state
    };
})(window);
