// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19g): the "Import from file" section of Settings → "Updates", for servers
// without internet: a new version, the malware rules, the vulnerability lists and the customisation
// packs, each one carried on a USB stick and uploaded here. Four parts that open one at a time on a
// click; each part's body sits inside its own container.
// Pure renderers: the state comes from updates_import.js, which also wires the buttons and uploads.
// Pack labels, ids and contents, versions and keys come from files or the server: always escaped.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const PARTS = ['app', 'rules', 'vuln', 'packs'];
    const TITLES = {
        app: 'updates.import.app.title',
        rules: 'updates.import.rules.title',
        vuln: 'updates.import.vuln.title',
        packs: 'updates.import.packs.title'
    };

    // the official files of each list (the same fixed addresses Omnia downloads from when online,
    // backend/src/vuln/feeds.rs); `meta`: the NVD checksum file published next to the list
    const NVD = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-';
    const OSV = 'https://storage.googleapis.com/osv-vulnerabilities/';
    const FEEDS = [
        { id: 'kev', label: 'updates.import.vuln.feed.kev', accept: '.json',
            url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' },
        { id: 'nvd_modified', label: 'updates.import.vuln.feed.nvd_modified', accept: '.gz',
            url: `${NVD}modified.json.gz`, meta: `${NVD}modified.meta` },
        { id: 'nvd_year', label: 'updates.import.vuln.feed.nvd_year', accept: '.gz', year: true },
        { id: 'osv_almalinux', label: 'updates.import.vuln.feed.osv_almalinux', accept: '.zip', url: `${OSV}AlmaLinux/all.zip` },
        { id: 'osv_rocky', label: 'updates.import.vuln.feed.osv_rocky', accept: '.zip', url: `${OSV}Rocky%20Linux/all.zip` },
        { id: 'osv_alpine', label: 'updates.import.vuln.feed.osv_alpine', accept: '.zip', url: `${OSV}Alpine/all.zip` }
    ];

    const ui = () => Omnia.updates.ui;
    const esc = value => ui().esc(value);
    const args = list => esc(JSON.stringify(list));

    function feedUrls(feed) {
        if (!feed.year) return { url: feed.url, meta: feed.meta || '' };
        const year = new Date().getFullYear();
        return { url: `${NVD}${year}.json.gz`, meta: `${NVD}${year}.meta` };
    }

    // ------------------------------------------------------------------ shared pieces

    // a hidden file input with a visible "Choose file…" label, and the chosen file's name
    function picker(slot, accept, file, busy, chooseKey) {
        const id = `updates-import-file-${slot}`;
        const chosen = file
            ? t('updates.import.chosen', { name: String(file.name || ''), size: ui().size(file.size) })
            : t('updates.import.no_file');
        return `<div class="updates-import-pick">
                <input type="file" id="${esc(id)}" class="updates-import-input" accept="${esc(accept)}"
                    data-on-change="Omnia.updates.importer.pick" data-args="${args([slot, '$el'])}"${busy ? ' disabled' : ''}>
                <label for="${esc(id)}" class="btn">${esc(t(chooseKey || 'updates.import.choose'))}</label>
                <span class="updates-muted" id="updates-import-chosen-${esc(slot)}">${esc(chosen)}</span>
            </div>`;
    }

    // the upload button, or the progress of the upload running for this slot
    function uploadRow(s, slot) {
        if (s.uploading === slot) {
            const text = s.phase === 'checking' ? t('updates.import.checking') : t('updates.import.uploading', { percent: Number(s.percent) });
            return `<div class="updates-import-progress" role="status" aria-live="polite">
                    <progress id="updates-import-progress" max="100" value="${Number(s.percent)}"></progress>
                    <span id="updates-import-progress-text">${esc(text)}</span>
                </div>`;
        }
        const ready = !!s.files[slot] && !s.uploading;
        return `<button type="button" class="btn" id="updates-import-go-${esc(slot)}"
                data-on-click="Omnia.updates.importer.upload" data-args="${args([slot])}"${ready ? '' : ' disabled'}>${esc(t('updates.import.upload'))}</button>`;
    }

    function head(id, open) {
        return `<h5 class="updates-import-head">
                <button type="button" class="updates-import-toggle" id="updates-import-toggle-${esc(id)}" aria-expanded="${open ? 'true' : 'false'}"
                    aria-controls="updates-import-body-${esc(id)}" data-on-click="Omnia.updates.importer.toggle" data-args="${args([id])}">
                    <span aria-hidden="true">${open ? '▾' : '▸'}</span> ${esc(t(TITLES[id]))}</button>
            </h5>`;
    }

    // ------------------------------------------------------------------ 1. new version

    function appBody(s, status) {
        const intro = `<p class="updates-help">${esc(t('updates.import.app.desc'))}</p>
            <p class="updates-muted">${esc(t('updates.import.app.platform', { platform: String(status.platform || '') }))}</p>`;
        if (!status.can_self_update) {
            return `${intro}<p class="updates-banner updates-banner-warn" id="updates-import-app-manual">${esc(t('updates.import.app.manual'))}</p>`;
        }
        const ready = s.importedVersion
            ? `<div class="updates-import-result" id="updates-import-app-ready">
                    <p class="updates-ok">✅ ${esc(t('updates.state.ready', { version: s.importedVersion }))}</p>
                    <button type="button" class="btn primary" id="updates-import-install" data-on-click="Omnia.updates.importer.installImported"${s.uploading ? ' disabled' : ''}>
                        ${esc(t('updates.install', { version: s.importedVersion }))}</button>
                </div>`
            : '';
        return `${intro}${picker('app', '.tar', s.files.app, !!s.uploading)}
            <div class="updates-row">${uploadRow(s, 'app')}</div>
            ${ready}`;
    }

    // ------------------------------------------------------------------ 2. malware rules

    function rulesBody(s) {
        const done = s.rulesVersion
            ? `<p class="updates-ok" id="updates-import-rules-done">✅ ${esc(t('updates.import.rules.done', { version: s.rulesVersion }))}</p>`
            : '';
        return `<p class="updates-help">${esc(t('updates.import.rules.desc'))}</p>
            ${picker('rules', '.tar', s.files.rules, !!s.uploading)}
            <div class="updates-row">${uploadRow(s, 'rules')}</div>
            ${done}`;
    }

    // ------------------------------------------------------------------ 3. vulnerability lists

    function lastManual(s, feed) {
        if (!s.vuln) return '';
        const at = s.vuln[feed.id];
        return at
            ? `<span class="updates-good">${esc(t('updates.import.vuln.last_manual', { when: ui().when(at) }))}</span>`
            : `<span class="updates-muted">${esc(t('updates.import.vuln.never_manual'))}</span>`;
    }

    function vulnResult(s, feed) {
        const r = s.vulnResults[feed.id];
        if (!r) return '';
        const records = `<p class="updates-ok">✅ ${esc(t('updates.import.vuln.done', { records: Number(r.records) || 0 }))}</p>`;
        if (!feed.meta && !feed.year) return records;
        return `${records}${r.verified
            ? `<p class="updates-good">${esc(t('updates.import.vuln.verified'))}</p>`
            : `<p class="updates-bad">⚠️ ${esc(t('updates.import.vuln.not_verified'))}</p>`}`;
    }

    function feedRow(s, feed) {
        const slot = `vuln_${feed.id}`;
        const urls = feedUrls(feed);
        const nvd = !!urls.meta;
        const yearHint = feed.year
            ? `<p class="updates-muted">${esc(t('updates.import.vuln.nvd_year_hint', { year: new Date().getFullYear() }))}</p>`
            : '';
        const meta = nvd
            ? `<dt>${esc(t('updates.import.vuln.meta_address'))}</dt><dd><code>${esc(urls.meta)}</code></dd>`
            : '';
        const metaSlot = `meta_${feed.id}`;
        const metaPick = nvd
            ? `<p class="updates-help">${esc(t('updates.import.vuln.meta_help'))}</p>
                ${picker(metaSlot, '.meta', s.files[metaSlot], !!s.uploading, 'updates.import.vuln.choose_meta')}`
            : '';
        return `<div class="updates-import-feed" id="updates-import-feed-${esc(feed.id)}" data-feed="${esc(feed.id)}">
                <h6>${esc(t(feed.label))} ${lastManual(s, feed)}</h6>
                <dl class="updates-facts">
                    <dt>${esc(t('updates.import.vuln.address'))}</dt><dd><code>${esc(urls.url)}</code></dd>
                    ${meta}
                </dl>
                ${yearHint}
                ${picker(slot, feed.accept, s.files[slot], !!s.uploading)}
                ${metaPick}
                <div class="updates-row">${uploadRow(s, slot)}</div>
                ${vulnResult(s, feed)}
            </div>`;
    }

    function vulnBody(s) {
        return `<p class="updates-help">${esc(t('updates.import.vuln.desc'))}</p>
            <p class="updates-banner updates-banner-info">${esc(t('updates.import.vuln.unsigned'))}</p>
            ${FEEDS.map(feed => feedRow(s, feed)).join('')}`;
    }

    // ------------------------------------------------------------------ 4. customisation packs

    function packRow(pack, index, busy) {
        const contents = Array.isArray(pack.contents) ? pack.contents : [];
        const list = contents.length
            ? `<ul class="updates-import-contents">${contents.map(c => `<li><code>${esc(c)}</code></li>`).join('')}</ul>`
            : '—';
        return `<tr>
                <td><strong>${esc(pack.label || pack.pack_id)}</strong><br><code>${esc(pack.pack_id)}</code>
                    ${pack.encrypted === true ? `<br><span class="updates-tag">🔐 ${esc(t('updates.import.packs.encrypted'))}</span>` : ''}</td>
                <td><code>${esc(pack.version)}</code></td>
                <td>${esc(ui().when(pack.installed_at) || '—')}</td>
                <td>${list}</td>
                <td><button type="button" class="btn" data-on-click="Omnia.updates.importer.removePack" data-args="${args([index])}"${busy ? ' disabled' : ''}>
                    ${esc(t('updates.import.packs.remove'))}</button></td>
            </tr>`;
    }

    function packList(s) {
        if (s.packsError) return `<p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.import.packs.load_error'))}</p>`;
        if (!Array.isArray(s.packs)) return `<p class="updates-muted">${esc(t('updates.checking'))}</p>`;
        if (!s.packs.length) return `<p class="updates-muted" id="updates-import-packs-empty">${esc(t('updates.import.packs.empty'))}</p>`;
        return `<div class="updates-table-wrap"><table class="updates-table" id="updates-import-packs-table">
                <thead><tr>
                    <th>${esc(t('updates.import.packs.col.pack'))}</th><th>${esc(t('updates.import.packs.col.version'))}</th>
                    <th>${esc(t('updates.import.packs.col.installed_at'))}</th><th>${esc(t('updates.import.packs.col.contents'))}</th><th></th>
                </tr></thead>
                <tbody>${s.packs.map((pack, i) => packRow(pack, i, !!s.uploading || s.removing)).join('')}</tbody>
            </table></div>`;
    }

    function keyBox(s) {
        let body;
        if (s.keyError) {
            body = `<p class="updates-banner updates-banner-warn" role="alert">${esc(t('updates.import.key.load_error'))}</p>`;
        } else if (!s.key) {
            body = `<button type="button" class="btn" id="updates-import-key-show" data-on-click="Omnia.updates.importer.loadKey">${esc(t('updates.import.key.show'))}</button>`;
        } else {
            body = `<label class="updates-field" for="updates-import-key-public">${esc(t('updates.import.key.public'))}
                    <textarea id="updates-import-key-public" class="updates-import-key" rows="2" readonly spellcheck="false" autocomplete="off">${esc(s.key.public_key)}</textarea>
                </label>
                <dl class="updates-facts">
                    <dt>${esc(t('updates.import.key.fingerprint'))}</dt><dd><code id="updates-import-key-fingerprint">${esc(s.key.fingerprint)}</code></dd>
                </dl>
                <button type="button" class="btn" id="updates-import-key-copy" data-on-click="Omnia.updates.importer.copyKey">${esc(t('updates.import.key.copy'))}</button>`;
        }
        return `<div class="updates-import-keybox" id="updates-import-key">
                <h6>🔑 ${esc(t('updates.import.key.title'))}</h6>
                <p class="updates-help">${esc(t('updates.import.key.desc'))}</p>
                ${body}
            </div>`;
    }

    function packsBody(s) {
        return `<p class="updates-help">${esc(t('updates.import.packs.desc'))}</p>
            ${picker('pack', '.omnia-pack', s.files.pack, !!s.uploading)}
            <div class="updates-row">${uploadRow(s, 'pack')}</div>
            <h6>${esc(t('updates.import.packs.list_title'))}</h6>
            ${packList(s)}
            ${keyBox(s)}`;
    }

    // ------------------------------------------------------------------ section

    const BODIES = { app: appBody, rules: rulesBody, vuln: vulnBody, packs: packsBody };

    function part(s, status, id) {
        const open = s.open[id] === true;
        return `<div class="updates-import-part" id="updates-import-part-${esc(id)}">
                ${head(id, open)}
                <div class="updates-import-body" id="updates-import-body-${esc(id)}"${open ? '' : ' hidden'}>${open ? BODIES[id](s, status) : ''}</div>
            </div>`;
    }

    // s: importer state; status: GET /api/updates/status
    function section(s, status) {
        return `<section class="updates-panel" id="updates-import" aria-labelledby="updates-import-title">
                <h4 id="updates-import-title">💾 ${esc(t('updates.import.title'))}</h4>
                <p class="updates-help">${esc(t('updates.import.desc'))}</p>
                <div class="updates-import-parts" id="updates-import-parts">
                    ${PARTS.map(id => part(s, status, id)).join('')}
                </div>
            </section>`;
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.importPanels = { section, PARTS, FEEDS };
})(window);
