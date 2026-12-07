// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Autopilot: view "Summaries and reports" (route "riepiloghi")
// Lists the morning summaries and weekly reports (GET /api/digests), offers the PDF of weekly
// reports, and lets an Admin generate one now and change the schedule (GET/PUT /api/digests/settings).
// Digest text may be written by the AI model: it is plain text and always escaped.
// Formatting helpers come from views/dashboard_digest.js (Omnia.digests.format).
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function() {
    const KINDS = ['morning', 'weekly'];
    const FIRST_LIMIT = 10;
    const MAX_LIMIT = 50; // the API accepts limit 1..50
    const LANGUAGES = [
        { code: 'it', name: 'Italiano' },
        { code: 'de', name: 'Deutsch' },
        { code: 'en', name: 'English' },
        { code: 'fr', name: 'Français' },
        { code: 'es', name: 'Español' }
    ];
    const HOURS = Array.from({ length: 24 }, (_, h) => h);
    const DAYS = [1, 2, 3, 4, 5, 6, 7]; // ISO, 1 = Monday
    const SETTING_KEYS = ['digest_language', 'morning_summary_hour', 'weekly_report_day', 'weekly_report_hour'];

    const esc = (value) => escapeHTML(value);
    const fmt = () => Omnia.digests.format;

    function emptyList() {
        return { items: [], limit: FIRST_LIMIT, loading: true, error: false, unavailable: false, seq: 0 };
    }

    const state = {
        root: null,
        lists: { morning: emptyList(), weekly: emptyList() },
        settings: null,        // last saved values
        draft: null,           // values in the form
        settingsState: 'loading', // loading | ok | error | unavailable
        savingSettings: false,
        running: new Set()
    };

    function isAdmin() {
        return typeof window.canDo === 'function' && window.canDo('admin');
    }

    // Automation activity behind each kind (its name is the singular label)
    const ACTIVITY = { morning: 'morning_summary', weekly: 'weekly_report' };

    function hourLabel(hour) {
        return String(hour).padStart(2, '0') + ':00';
    }

    // Weekday name in the UI language; 1 January 2024 was a Monday
    function dayLabel(isoDay) {
        const date = new Date(2024, 0, isoDay);
        try {
            return date.toLocaleDateString(window.currentLang || 'it', { weekday: 'long' });
        } catch (e) {
            return date.toLocaleDateString(undefined, { weekday: 'long' });
        }
    }

    // --- rendering -----------------------------------------------------------------------------

    function renderDigest(digest) {
        const f = fmt();
        const pdf = digest.kind === 'weekly' && digest.has_pdf === true
            ? `<a class="btn digest-pdf-link" href="/api/digests/${Number(digest.id)}/pdf" download="omnia-weekly-report-${Number(digest.id)}.pdf">${t('digests.download_pdf')}</a>`
            : '';
        return `
            <article class="digest-entry">
                <div class="digest-meta">
                    ${f.sourceBadge(digest)}
                    <span>${f.period(digest)}</span>
                    <span class="digest-created">${t('digests.created', { time: esc(f.formatTime(digest.created_at)) })}</span>
                    ${pdf}
                </div>
                ${f.textBlock(digest)}
            </article>`;
    }

    function renderListBody(kind) {
        const list = state.lists[kind];
        if (list.unavailable) return `<p class="digest-state">${t('digests.unavailable')}</p>`;
        if (list.error) {
            return `<div class="digest-state digest-error" role="alert">
                <p>${t('digests.error.load')}</p>
                <button type="button" class="btn" data-on-click="OmniaDigests.reloadKind" data-args='["${kind === 'weekly' ? 'weekly' : 'morning'}"]'>${t('digests.retry')}</button>
            </div>`;
        }
        if (!list.items.length) {
            return `<p class="digest-state">${list.loading ? t('loading') : t('digests.empty')}</p>`;
        }
        const canLoadMore = list.items.length >= list.limit && list.limit < MAX_LIMIT;
        const more = canLoadMore
            ? `<div class="digest-more"><button type="button" class="btn" ${list.loading ? 'disabled' : ''} data-on-click="OmniaDigests.loadMore" data-args='["${kind === 'weekly' ? 'weekly' : 'morning'}"]'>${t('digests.load_more')}</button></div>`
            : '';
        return list.items.map(renderDigest).join('') + more;
    }

    function renderRunButton(kind) {
        if (!isAdmin() || state.lists[kind].unavailable) return '';
        const busy = state.running.has(kind) ? 'disabled' : '';
        return `<button type="button" class="btn digest-run" ${busy} data-on-click="OmniaDigests.runNow" data-args='["${kind === 'weekly' ? 'weekly' : 'morning'}"]'>${t('digests.generate_now')}</button>`;
    }

    function renderSection(kind) {
        return `
            <section class="digest-section">
                <div class="digest-section-header">
                    <h3>${kind === 'weekly' ? '📊' : '☀️'} ${t('digests.kind.' + kind)}</h3>
                    ${renderRunButton(kind)}
                </div>
                <div class="digest-list" aria-live="polite">${renderListBody(kind)}</div>
            </section>`;
    }

    function renderSelect(key, options, disabled) {
        const current = state.draft ? String(state.draft[key]) : '';
        const items = options.map(o =>
            `<option value="${esc(o.value)}" ${String(o.value) === current ? 'selected' : ''}>${esc(o.label)}</option>`
        ).join('');
        return `
            <label class="digest-setting">
                <span>${t('digests.settings.' + key)}</span>
                <select ${disabled ? 'disabled' : ''} data-on-change="OmniaDigests.setDraft" data-args='["${esc(key)}","$value"]'>${items}</select>
            </label>`;
    }

    function renderSettings() {
        if (state.settingsState === 'loading') return `<p class="digest-state">${t('loading')}</p>`;
        if (state.settingsState === 'unavailable') return `<p class="digest-state">${t('digests.unavailable')}</p>`;
        if (state.settingsState === 'error') return `<p class="digest-state digest-error" role="alert">${t('digests.settings.load_error')}</p>`;
        const admin = isAdmin();
        const locked = !admin || state.savingSettings;
        const save = admin
            ? `<button type="button" class="btn primary" ${state.savingSettings ? 'disabled' : ''} data-on-click="OmniaDigests.saveSettings">${t('digests.settings.save')}</button>`
            : `<p class="digest-readonly">🔒 ${t('digests.settings.read_only')}</p>`;
        return `
            <div class="digest-settings-grid">
                ${renderSelect('digest_language', LANGUAGES.map(l => ({ value: l.code, label: l.name })), locked)}
                ${renderSelect('morning_summary_hour', HOURS.map(h => ({ value: h, label: hourLabel(h) })), locked)}
                ${renderSelect('weekly_report_day', DAYS.map(d => ({ value: d, label: dayLabel(d) })), locked)}
                ${renderSelect('weekly_report_hour', HOURS.map(h => ({ value: h, label: hourLabel(h) })), locked)}
            </div>
            <p class="digest-hint">${t('digests.settings.hint')}</p>
            ${save}`;
    }

    function render() {
        const root = state.root;
        if (!root || !root.isConnected) return;
        root.innerHTML = `
            <div class="digests-view">
                <div class="digests-header">
                    <h2>${t('digests.title')}</h2>
                    <p class="digests-subtitle">${t('digests.subtitle')}</p>
                </div>
                <div class="digests-columns">
                    ${KINDS.map(renderSection).join('')}
                </div>
                <section class="digest-section digest-settings">
                    <div class="digest-section-header"><h3>⚙️ ${t('digests.settings.title')}</h3></div>
                    ${renderSettings()}
                </section>
            </div>`;
    }

    // --- data ----------------------------------------------------------------------------------

    async function loadKind(kind) {
        const list = state.lists[kind];
        const seq = ++list.seq;
        list.loading = true;
        list.error = false;
        render();
        let next = null;
        try {
            const { ok, status, data: body } = await Omnia.api.get('/api/digests?kind=' + kind + '&limit=' + list.limit, { withStatus: true });
            if (status === 404) next = { unavailable: true };
            else if (!ok) next = { error: true };
            else {
                next = { items: Array.isArray(body && body.digests) ? body.digests : [] };
            }
        } catch (e) {
            console.debug('Digests: loading ' + kind + ' failed', e);
            next = { error: true };
        }
        if (seq !== list.seq) return;
        state.lists[kind] = {
            ...list,
            loading: false,
            error: !!next.error,
            unavailable: !!next.unavailable,
            items: next.items || (next.error ? list.items : [])
        };
        render();
    }

    function pickSettings(body) {
        const source = body && typeof body.settings === 'object' && body.settings ? body.settings : (body || {});
        const out = {};
        SETTING_KEYS.forEach(key => { out[key] = source[key]; });
        return out;
    }

    async function loadSettings() {
        try {
            const { ok, status, data } = await Omnia.api.get('/api/digests/settings', { withStatus: true });
            if (status === 404) {
                state.settingsState = 'unavailable';
            } else if (!ok) {
                state.settingsState = 'error';
            } else {
                state.settings = pickSettings(data);
                state.draft = { ...state.settings };
                state.settingsState = 'ok';
            }
        } catch (e) {
            console.debug('Digests: loading settings failed', e);
            state.settingsState = 'error';
        }
        render();
    }

    // --- actions -------------------------------------------------------------------------------

    function validKind(kind) {
        return KINDS.includes(kind);
    }

    function reloadKind(kind) {
        if (validKind(kind)) loadKind(kind);
    }

    function loadMore(kind) {
        if (!validKind(kind) || state.lists[kind].loading) return;
        state.lists[kind] = { ...state.lists[kind], limit: MAX_LIMIT };
        loadKind(kind);
    }

    function setDraft(key, value) {
        if (!SETTING_KEYS.includes(key) || !state.draft) return;
        state.draft = { ...state.draft, [key]: key === 'digest_language' ? String(value) : Number(value) };
    }

    async function saveSettings() {
        if (!isAdmin() || !state.draft || state.savingSettings) return;
        state.savingSettings = true;
        render();
        try {
            const payload = {
                digest_language: String(state.draft.digest_language),
                morning_summary_hour: Number(state.draft.morning_summary_hour),
                weekly_report_day: Number(state.draft.weekly_report_day),
                weekly_report_hour: Number(state.draft.weekly_report_hour)
            };
            const { ok, status, data } = await Omnia.api.put('/api/digests/settings', payload, { withStatus: true });
            if (ok) {
                // an empty body keeps what was sent
                const saved = data ? { ...payload, ...pickSettings(data) } : payload;
                state.settings = saved;
                state.draft = { ...saved };
                showToast(t('digests.settings.saved'), 'success');
            } else if (status === 400) {
                showToast(t('digests.settings.invalid'), 'error', 5000);
            } else if (status !== 403) {
                // 403 is already explained once for every request in api_client.js
                showToast(t('digests.settings.save_error'), 'error', 5000);
            }
        } catch (e) {
            console.error('Digests: saving settings failed', e);
            showToast(t('digests.settings.save_error'), 'error', 5000);
        }
        state.savingSettings = false;
        render();
    }

    async function runNow(kind) {
        if (!validKind(kind) || !isAdmin() || state.running.has(kind)) return;
        const ok = await window.showConfirmDialog({
            title: t('digests.dialog.run.title'),
            message: t('digests.dialog.run.message', { kind: t('automation.activity.' + ACTIVITY[kind] + '.name') }),
            confirmText: t('digests.generate_now'),
            variant: 'primary',
            icon: '⚡'
        });
        if (!ok) return;
        state.running.add(kind);
        render();
        try {
            const { ok, status, data: body } = await Omnia.api.post('/api/digests/' + kind + '/run', undefined, { withStatus: true });
            if (ok) {
                // {"digest": null} (or an empty body) means the run wrote nothing for this period
                if (body && body.digest) showToast(t('digests.toast.run'), 'success');
                else showToast(t('digests.toast.run_none'), 'info');
            } else if (status === 409) {
                showToast(t('digests.error.activity_off'), 'warning', 6000);
            } else if (status !== 403) {
                showToast(t('digests.error.run_failed'), 'error', 5000);
            }
        } catch (e) {
            console.error('Digests: generating ' + kind + ' failed', e);
            showToast(t('digests.error.run_failed'), 'error', 5000);
        }
        state.running.delete(kind);
        await loadKind(kind);
    }

    async function renderDigestsView(container) {
        state.root = container;
        state.lists = { morning: emptyList(), weekly: emptyList() };
        state.settingsState = 'loading';
        state.settings = null;
        state.draft = null;
        state.savingSettings = false;
        render();
        await Promise.all([loadKind('morning'), loadKind('weekly'), loadSettings()]);
    }

    window.OmniaDigests = { reloadKind, loadMore, setDraft, saveSettings, runNow };
    window.renderDigestsView = renderDigestsView;
})();
