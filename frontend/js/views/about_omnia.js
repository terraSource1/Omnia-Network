// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - "About Omnia" of the user menu (session 20a): version (GET /api/system/version),
// licence, copyright, the "Source code" link (AGPL-3.0 section 13: network users are offered the source)
// and the full licence and third-party notices (GET /api/system/about/license and /notices, plain text
// shown with textContent). Every logged-in user opens it.
// Settings → System has the Admin field of the link (PUT /api/settings/source-url); OMNIA_SOURCE_URL on
// the server wins and locks the field. No link: the page says the operator provides the source on request.
// Session 20b-lic: the "Licence and responsibility" panel, read-only for every user: who may change
// the licence, no warranty / no liability, the Terms of Use (GET /api/system/about/terms, plain
// text), who confirmed the lawful use of scans (GET /api/system/scan-terms: name and date only) and
// the SHA-256 of the running program (`program_sha256` of /api/system/about).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const ABOUT = '/api/system/about';
    const VERSION = '/api/system/version';
    const TEXTS = { license: '/api/system/about/license', notices: '/api/system/about/notices', terms: '/api/system/about/terms' };
    const SCAN_TERMS = '/api/system/scan-terms';
    const SHA256_RE = /^[0-9a-f]{64}$/;
    // "Copyright (C) 2026 <holder>" -> "<holder>"
    const COPYRIGHT_PREFIX_RE = /^Copyright\s+\(C\)\s+[0-9]{4}(-[0-9]{4})?\s+/i;
    const SOURCE_SETTING = '/api/settings/source-url';
    // the server accepts only these (backend/src/about.rs valid_source_url)
    const LINK_RE = /^https?:\/\/[^\s"<>\\`]+$/i;

    function esc(value) {
        return escapeHTML(String(value === null || value === undefined ? '' : value));
    }

    function safeLink(url) {
        const text = String(url || '').trim();
        return LINK_RE.test(text) ? text : '';
    }

    function sourceHtml(info) {
        const url = safeLink(info && info.source_url);
        if (!url) return `<p class="about-omnia-source-none" data-testid="about-source-none">${esc(t('about.source_none'))}</p>`;
        return `<a class="about-omnia-source-link" data-testid="about-source-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(t('about.source'))}</a>
                <span class="about-omnia-source-url">${esc(url)}</span>`;
    }

    function textBlock(kind, titleKey) {
        return `<details class="about-omnia-text">
                    <summary>${esc(t(titleKey))}</summary>
                    <pre id="about-text-${esc(kind)}" class="about-omnia-pre">${esc(t('about.loading'))}</pre>
                </details>`;
    }

    function scanTermsText(scan) {
        if (!scan || scan.accepted !== true) return t('about.licence_panel.scan_terms_none');
        const when = new Date(String(scan.at || ''));
        if (!scan.by || isNaN(when.getTime())) return t('about.licence_panel.scan_terms_yes');
        return t('about.licence_panel.scan_terms_by', { name: String(scan.by), date: when.toLocaleDateString() });
    }

    // read-only: texts only, no field or button that changes anything
    function licencePanelHtml(info, scan) {
        const data = info || {};
        const holder = String(data.copyright || '').replace(COPYRIGHT_PREFIX_RE, '') || '—';
        const hash = SHA256_RE.test(String(data.program_sha256 || '')) ? data.program_sha256 : '';
        return `<section class="about-licence-panel" data-testid="about-licence-panel" aria-labelledby="about-licence-title">
                    <h3 id="about-licence-title" class="about-licence-title">${esc(t('about.licence_panel.title'))}</h3>
                    <p class="about-licence-warning" data-testid="about-no-liability">${esc(t('about.licence_panel.no_liability'))}</p>
                    <p class="about-licence-warning">${esc(t('about.licence_panel.risk'))}</p>
                    <p class="about-omnia-note">${esc(t('about.licence_panel.licence'))}</p>
                    <p class="about-omnia-note" data-testid="about-who-changes">${esc(t('about.licence_panel.who_changes', { holder }))}</p>
                    <p class="about-omnia-note">${esc(t('about.licence_panel.trademarks'))}</p>
                    <p class="about-omnia-note" data-testid="about-scan-terms">${esc(scanTermsText(scan))}</p>
                    <dl class="about-omnia-facts">
                        <dt>${esc(t('about.licence_panel.program_hash'))}</dt>
                        <dd><code class="about-licence-hash" data-testid="about-program-hash">${esc(hash || t('about.licence_panel.hash_unavailable'))}</code></dd>
                    </dl>
                    <p class="about-omnia-note">${esc(t('about.licence_panel.hash_note'))}</p>
                    ${textBlock('terms', 'about.licence_panel.show_terms')}
                </section>`;
    }

    // the page, from the answers of /api/system/about and /api/system/version (either may be missing)
    // and /api/system/scan-terms
    function aboutHtml(info, version, scan) {
        const data = info || {};
        const versionText = (version && version.version) || data.version || '—';
        const licence = data.license_name ? `${data.license_name} (${data.license || ''})` : (data.license || '—');
        return `
            <div class="about-omnia" role="document">
                <div class="about-omnia-head">
                    <h2 class="about-omnia-title">ℹ️ ${esc(t('about.title'))}</h2>
                    <button type="button" class="panel-btn" data-on-click="hideModalOverlay" aria-label="${esc(t('about.close'))}">✕</button>
                </div>
                <dl class="about-omnia-facts">
                    <dt>${esc(t('about.version'))}</dt><dd data-testid="about-version">${esc(versionText)}</dd>
                    <dt>${esc(t('about.license'))}</dt><dd data-testid="about-license">${esc(licence)}</dd>
                    <dt>${esc(t('about.copyright'))}</dt><dd data-testid="about-copyright">${esc(data.copyright || '—')}</dd>
                    <dt>${esc(t('about.source'))}</dt><dd>${sourceHtml(data)}</dd>
                </dl>
                <p class="about-omnia-note">${esc(t('about.source_intro'))}</p>
                <p class="about-omnia-note">${esc(t('about.no_warranty'))}</p>
                ${textBlock('license', 'about.show_license')}
                ${textBlock('notices', 'about.show_notices')}
                ${licencePanelHtml(data, scan)}
            </div>`;
    }

    async function loadText(kind) {
        const box = document.getElementById('about-text-' + kind);
        if (!box) return;
        try {
            const res = await Omnia.api.raw(TEXTS[kind]);
            // plain text, never parsed as HTML
            box.textContent = res.ok ? await res.text() : t('about.load_error');
        } catch (e) {
            box.textContent = t('about.load_error');
        }
    }

    async function openModal() {
        const overlay = document.getElementById('modal-overlay');
        const content = document.getElementById('modal-content-area');
        if (!overlay || !content) return;
        content.innerHTML = aboutHtml(null, null, null);
        overlay.style.display = 'flex';
        const [info, version, scan] = await Promise.all([
            Omnia.api.get(ABOUT, { orNull: true }).catch(() => null),
            Omnia.api.get(VERSION, { orNull: true }).catch(() => null),
            Omnia.api.get(SCAN_TERMS, { orNull: true }).catch(() => null)
        ]);
        content.innerHTML = aboutHtml(info, version, scan);
        await Promise.all([loadText('license'), loadText('notices'), loadText('terms')]);
    }

    // ---- Settings → System: the Admin field ----

    function renderSourceUrlCard() {
        return `
            <div class="settings-card" id="source-url-settings-card">
                <div class="settings-card-header">
                    <div>
                        <h3><span>⚖️</span> ${esc(t('about.settings.title'))}</h3>
                        <p>${esc(t('about.settings.desc'))}</p>
                        <p class="about-source-admin-only">${esc(t('about.licence_panel.settings_admin_only'))}</p>
                    </div>
                </div>
                <form class="about-source-form" data-on-submit="Omnia.about.saveSourceUrl" data-prevent="1" novalidate>
                    <label class="about-source-label" for="about-source-url-input">${esc(t('about.settings.label'))}</label>
                    <div class="about-source-row">
                        <input type="text" id="about-source-url-input" class="about-source-input" autocomplete="off" spellcheck="false" placeholder="https://" maxlength="500" disabled>
                        <button type="submit" class="btn primary" id="about-source-url-save" disabled>${esc(t('about.settings.save'))}</button>
                    </div>
                    <p id="about-source-url-note" class="about-source-note" role="status" hidden></p>
                </form>
            </div>`;
    }

    function note(text, isError) {
        const box = document.getElementById('about-source-url-note');
        if (!box) return;
        box.textContent = text || '';
        box.hidden = !text;
        box.classList.toggle('about-source-note-error', !!isError);
    }

    function setLocked(locked) {
        const input = document.getElementById('about-source-url-input');
        const save = document.getElementById('about-source-url-save');
        if (input) input.disabled = locked;
        if (save) save.disabled = locked;
    }

    async function loadSourceUrl() {
        const input = document.getElementById('about-source-url-input');
        if (!input) return;
        const info = await Omnia.api.get(ABOUT, { orNull: true }).catch(() => null);
        if (!info) return note(t('about.load_error'), true);
        input.value = String(info.source_url || '');
        setLocked(!!info.source_url_from_env);
        note(info.source_url_from_env ? t('about.settings.from_env') : '', false);
    }

    async function saveSourceUrl() {
        const input = document.getElementById('about-source-url-input');
        if (!input) return;
        const value = String(input.value || '').trim();
        if (value && !safeLink(value)) return note(t('about.settings.invalid'), true);
        const res = await Omnia.api.put(SOURCE_SETTING, { source_url: value }, { withStatus: true }).catch(() => null);
        if (res && res.ok) {
            input.value = String((res.data && res.data.source_url) || '');
            note(t('about.settings.saved'), false);
            return;
        }
        const code = res && res.data && res.data.detail;
        if (code === 'invalid_source_url') return note(t('about.settings.invalid'), true);
        if (code === 'source_url_set_by_environment') {
            setLocked(true);
            return note(t('about.settings.from_env'), true);
        }
        note(t('about.settings.error'), true);
    }

    Omnia.about = { openModal, aboutHtml, licencePanelHtml, loadSourceUrl, saveSourceUrl };
    Omnia.settings = Omnia.settings || {};
    Omnia.settings.renderSourceUrlCard = renderSourceUrlCard;
})(window);
