// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Shield: the proposal panel for one "da proteggere" finding (session 12, VP3/VP5).
// The Admin picks the measure, the allowed sources (IPv4 or IPv4/CIDR, checked here and again by the
// server) and the expiry (default 14 days, at most 90); POST /api/shield/proposals answers with the
// rule packs to copy (iptables, nftables, Windows Defender Firewall, generic text) built by the server
// from validated values only. "Applica su questo server" is offered only when the server says this
// host's firewall can do it, after a confirm dialog; the answer says honestly whether the rule is in
// the firewall or only recorded. Omnia never applies anything by itself.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const MAX_SOURCES = 32;
    const DEFAULT_DAYS = 14;
    const MAX_DAYS = 90;
    // measure kinds that let traffic through only from the allowed sources
    const WITH_SOURCES = ['restrict_port', 'segment'];
    // states "Apply on this server" starts from (a recorded-only rule may be retried)
    const APPLY_FROM = ['proposed', 'recorded_only'];
    // refusal codes of the shield routes with their own text
    const ERROR_KEYS = {
        confirm_required: 'shield.error.confirm_required',
        invalid_request: 'shield.error.invalid_request',
        invalid_source: 'shield.error.invalid_source',
        sources_required: 'shield.error.sources_required',
        finding_not_found: 'shield.error.finding_not_found',
        measure_not_found: 'shield.error.measure_not_found',
        protection_exists: 'shield.error.protection_exists',
        device_ip_unknown: 'shield.error.device_ip_unknown',
        invalid_measure: 'shield.error.invalid_measure',
        wrong_state: 'shield.error.wrong_state',
        no_rules: 'shield.error.no_rules',
        omnia_port: 'shield.error.omnia_port',
        expiry_out_of_range: 'shield.error.expiry_out_of_range',
        already_removed: 'shield.error.already_removed',
        bad_json: 'shield.error.bad_json',
        storage: 'shield.error.storage'
    };

    const state = { slot: null, candidate: null, onChange: null, measureIndex: 0, result: null, error: '', busy: false };

    const v = () => Omnia.shield.view;
    const esc = value => v().esc(value);

    // one plain IPv4 address, no leading zeros
    function isIpv4(text) {
        const parts = String(text).split('.');
        return parts.length === 4 && parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
    }

    // "10.0.0.5, 192.168.1.0/24" → { sources: [...], invalid: [...] }; /0 (everyone) is refused
    function parseSources(text) {
        const tokens = String(text || '').split(/[\s,;]+/).filter(Boolean);
        const sources = [];
        const invalid = [];
        tokens.forEach(token => {
            const [ip, prefix, extra] = token.split('/');
            const okPrefix = prefix === undefined || (/^([1-9]|[12]\d|3[0-2])$/.test(prefix));
            if (extra === undefined && isIpv4(ip) && okPrefix) {
                if (!sources.includes(token)) sources.push(token);
            } else {
                invalid.push(token);
            }
        });
        return { sources, invalid, tooMany: sources.length > MAX_SOURCES };
    }

    function parseDays(text) {
        const n = Number(String(text || '').trim());
        return Number.isInteger(n) && n >= 1 && n <= MAX_DAYS ? n : null;
    }

    function measures() {
        const c = state.candidate;
        return c && Array.isArray(c.measures) ? c.measures : [];
    }

    function currentMeasure() {
        return measures()[state.measureIndex] || measures()[0] || null;
    }

    function needsSources(measure) {
        return WITH_SOURCES.includes(v().kindOf(measure));
    }

    function measureInfo(measure) {
        if (!measure) return '';
        const refs = (Array.isArray(measure.refs) ? measure.refs : [])
            .map(r => (Omnia.threatNews && Omnia.threatNews.view ? Omnia.threatNews.view.safeLink(r) : (/^https:\/\//.test(String(r)) ? String(r) : '')))
            .filter(Boolean)
            .map(r => `<li><a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></li>`).join('');
        const sideEffects = v().measureText(measure, 'side_effects');
        return `<p><strong>${esc(v().measureText(measure, 'title'))}</strong> · <span class="sh-muted">${esc(v().kindLabel(measure))} · ${esc(v().portsText(measure))}</span></p>
            <p>${esc(v().measureText(measure, 'why'))}</p>
            ${sideEffects ? `<p class="sh-muted"><strong>${esc(t('shield.proposal.side_effects'))}</strong> ${esc(sideEffects)}</p>` : ''}
            ${refs ? `<ul class="sh-refs">${refs}</ul>` : ''}`;
    }

    function measureSelect() {
        const list = measures();
        if (list.length < 2) return '';
        const options = list.map((m, i) => `<option value="${i}" ${i === state.measureIndex ? 'selected' : ''}>${esc(v().measureText(m, 'title'))} — ${esc(v().portsText(m))}</option>`).join('');
        return `<label>${esc(t('shield.proposal.measure'))}
            <select id="sh-p-measure" data-on-change="Omnia.shield.proposal.pickMeasure" data-args='["$el"]'>${options}</select></label>`;
    }

    function renderForm() {
        const measure = currentMeasure();
        const sources = needsSources(measure)
            ? `<label>${esc(t('shield.proposal.sources'))}
                <textarea id="sh-p-sources" rows="3" spellcheck="false" autocomplete="off" placeholder="192.0.2.10, 198.51.100.0/24"></textarea></label>
               <p class="sh-muted">${esc(t('shield.proposal.sources_hint', { max: MAX_SOURCES }))}</p>`
            : `<p class="sh-muted">${esc(t('shield.proposal.no_sources'))}</p>`;
        return `<form class="sh-form" data-on-submit="Omnia.shield.proposal.submit" data-prevent="1">
                ${measureSelect()}
                ${measureInfo(measure)}
                ${sources}
                <label>${esc(t('shield.proposal.days'))}
                    <input type="number" id="sh-p-days" min="1" max="${MAX_DAYS}" value="${DEFAULT_DAYS}"></label>
                <p class="sh-muted">${esc(t('shield.proposal.days_hint', { max: MAX_DAYS }))}</p>
                ${state.error ? `<p class="sh-banner sh-banner-warn" role="alert">${esc(state.error)}</p>` : ''}
                <div class="sh-actions">
                    <button type="submit" class="btn btn-primary" ${state.busy ? 'disabled' : ''}>${esc(t('shield.proposal.generate'))}</button>
                    <button type="button" class="btn" data-on-click="Omnia.shield.view.closeProposal">${esc(t('shield.close'))}</button>
                </div>
            </form>`;
    }

    const packsOf = result => Omnia.shield.packs.packsOf(result);

    // POST /api/shield/proposals answers {protection, apply: {available, firewall_available, reason, chain}}
    function fromProposal(data) {
        const p = data && data.protection ? data.protection : (data || {});
        const apply = data && data.apply && typeof data.apply === 'object' ? data.apply : {};
        return { ...p, apply_available: apply.available === true, firewall_available: apply.firewall_available !== false, chain: apply.chain || '', apply_reason: apply.reason || '' };
    }

    function canApply(result) {
        return !!result && result.apply_available === true && APPLY_FROM.includes(String(result.state));
    }

    // what "Apply on this server" would do here, said before the Admin clicks
    function applyNotes(result) {
        const notes = [t('shield.apply.hint')];
        if (result.chain === 'FORWARD') notes.push(t('shield.apply.forward_only'));
        if (!result.firewall_available) notes.push(t('shield.apply.will_record_only'));
        return notes.map((n, i) => `<p class="${i === notes.length - 1 && !result.firewall_available ? 'sh-banner sh-banner-warn' : 'sh-muted'}">${esc(n)}</p>`).join('');
    }

    function applySection(result) {
        if (result && result.existing && result.apply_available === undefined) {
            return `<p class="sh-muted">${esc(t('shield.apply.reopen_hint'))}</p>`;
        }
        if (!canApply(result)) {
            const key = result && result.apply_reason === 'omnia_port' ? 'shield.error.omnia_port' : 'shield.apply.not_available';
            return result && APPLY_FROM.includes(String(result.state)) ? `<p class="sh-muted">${esc(t(key))}</p>` : '';
        }
        return `<div class="sh-actions">
                <button type="button" class="btn btn-warning" data-on-click="Omnia.shield.proposal.apply" ${state.busy ? 'disabled' : ''}>${esc(t('shield.apply.button'))}</button>
            </div>
            ${applyNotes(result)}`;
    }

    function renderResult() {
        const result = state.result;
        const packs = packsOf(result);
        const blocks = Omnia.shield.packs.render(packs);
        const outcome = result.outcome ? `<p class="sh-banner ${result.outcome.ok ? 'sh-banner-ok' : 'sh-banner-warn'}" role="status">${esc(result.outcome.text)}</p>` : '';
        const expires = v().when(result.expires_at);
        return `${outcome}
            <p>${Omnia.shield.lists ? Omnia.shield.lists.stateBadge(result) : ''}
               ${expires ? `<span class="sh-muted">${esc(t('shield.expires_on', { date: expires }))}</span>` : ''}</p>
            <p class="sh-muted">${esc(t('shield.proposal.copy_hint'))}</p>
            ${blocks || `<p class="sh-muted">${esc(t('shield.proposal.no_rules'))}</p>`}
            <div class="sh-actions">
                ${blocks && result.state === 'proposed' ? `<button type="button" class="btn" data-on-click="Omnia.shield.proposal.markCopied" ${state.busy ? 'disabled' : ''}>${esc(t('shield.proposal.mark_copied'))}</button>` : ''}
                <button type="button" class="btn" data-on-click="Omnia.shield.view.closeProposal">${esc(t('shield.close'))}</button>
            </div>
            ${applySection(result)}`;
    }

    function render() {
        if (!state.slot) return;
        const c = state.candidate;
        if (!c) {
            state.slot.innerHTML = '';
            return;
        }
        const content = state.result ? renderResult() : renderForm();
        state.slot.innerHTML = `<section class="glass-panel sh-panel" aria-label="${esc(t('shield.proposal.title'))}">
                <h3>${esc(t('shield.proposal.title'))}</h3>
                <p><strong>${esc(c.name || c.ip || '')}</strong> ${c.ip && c.name ? `<span class="sh-muted">${esc(c.ip)}</span>` : ''}
                   · <code>${esc(c.cve)}</code> ${v().priorityBadges(c)}</p>
                ${content}
            </section>`;
    }

    // `existing` (from "Open"): the finding's current protection, shown instead of a new form
    function mount(slot, candidate, onChange, existing) {
        const same = state.candidate && candidate && v().keyOf(state.candidate) === v().keyOf(candidate);
        state.slot = slot;
        state.onChange = onChange;
        if (!same || existing !== undefined) {
            state.candidate = candidate;
            state.measureIndex = 0;
            state.result = existing ? { ...existing, existing: true } : null;
            state.error = '';
            state.busy = false;
        }
        render();
    }

    function pickMeasure(el) {
        const i = Number(el && el.value);
        state.measureIndex = Number.isInteger(i) && i >= 0 && i < measures().length ? i : 0;
        state.error = '';
        render();
    }

    function readValue(id) {
        const el = state.slot && state.slot.querySelector(id);
        return el ? String(el.value || '') : '';
    }

    // the body of POST /api/shield/proposals, or an error text
    function buildBody(measure, sourcesText, daysText) {
        const days = parseDays(daysText);
        if (days === null) return { error: t('shield.proposal.bad_days', { max: MAX_DAYS }) };
        let sources = [];
        if (needsSources(measure)) {
            const parsed = parseSources(sourcesText);
            if (parsed.invalid.length) return { error: t('shield.proposal.bad_sources', { values: parsed.invalid.slice(0, 5).join(', ') }) };
            if (parsed.tooMany) return { error: t('shield.proposal.too_many', { max: MAX_SOURCES }) };
            if (!parsed.sources.length) return { error: t('shield.proposal.need_sources') };
            sources = parsed.sources;
        }
        const c = state.candidate;
        return { body: { asset_kind: c.asset_kind, asset_id: Number(c.asset_id), cve: c.cve, measure_id: measure.id, allowed_sources: sources, expires_days: days } };
    }

    function serverError(e, fallbackKey) {
        const code = String((e && e.body && (e.body.code || e.body.detail)) || '');
        if (ERROR_KEYS[code]) return t(ERROR_KEYS[code]);
        return code ? t('shield.server_refused', { detail: code }) : t(fallbackKey);
    }

    async function submit() {
        const measure = currentMeasure();
        if (!measure || state.busy) return;
        const built = buildBody(measure, readValue('#sh-p-sources'), readValue('#sh-p-days'));
        if (built.error) {
            state.error = built.error;
            render();
            return;
        }
        state.busy = true;
        state.error = '';
        render();
        try {
            state.result = fromProposal(await Omnia.api.post('/api/shield/proposals', built.body));
        } catch (e) {
            state.error = serverError(e, 'shield.proposal.failed');
        }
        state.busy = false;
        render();
        if (state.result && state.onChange) state.onChange();
    }

    async function copy(index, part) {
        const pack = packsOf(state.result)[Number(index)];
        const text = pack && (part === 'removal' ? pack.removal : pack.rules);
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            if (typeof window.showToast === 'function') window.showToast(t('shield.copied'), 'success', 3000);
        } catch (e) {
            if (typeof window.showToast === 'function') window.showToast(t('shield.copy_failed'), 'error', 5000);
        }
    }

    function protectionId() {
        const id = Number(state.result && state.result.id);
        return Number.isInteger(id) && id > 0 ? id : null;
    }

    // the Admin says the rules were put on the device's firewall: Omnia cannot see that, it is "copied"
    async function markCopied() {
        const id = protectionId();
        if (!id || state.busy) return;
        state.busy = true;
        render();
        try {
            const data = await Omnia.api.post(`/api/shield/protections/${id}/mark-copied`, {});
            state.result = { ...state.result, ...((data && data.protection) || {}), outcome: { ok: true, text: t('shield.outcome.copied') } };
        } catch (e) {
            state.result = { ...state.result, outcome: { ok: false, text: serverError(e, 'shield.action_failed') } };
        }
        state.busy = false;
        render();
        if (state.onChange) state.onChange();
    }

    // the answer's enforcement says what really happened on this host's firewall
    function applyOutcome(data) {
        const p = data && data.protection ? { ...data.protection, enforcement: data.enforcement || data.protection.enforcement } : (data || {});
        const inFirewall = p.enforcement === 'firewall';
        return { ...p, outcome: { ok: inFirewall, text: t(inFirewall ? 'shield.outcome.applied' : 'shield.outcome.recorded_only') } };
    }

    async function apply() {
        const id = protectionId();
        if (!id || state.busy || !canApply(state.result)) return;
        const c = state.candidate;
        const ok = await window.showConfirmDialog({
            title: t('shield.apply.confirm_title'),
            message: t(state.result.firewall_available ? 'shield.apply.confirm_text' : 'shield.apply.confirm_text_record_only', { device: c.name || c.ip || '', cve: c.cve, date: v().when(state.result.expires_at) || '—' }),
            confirmText: t('shield.apply.button'),
            variant: 'warning'
        });
        if (!ok) return;
        state.busy = true;
        render();
        try {
            const data = await Omnia.api.post(`/api/shield/protections/${id}/apply`, { confirm: true });
            state.result = { ...state.result, ...applyOutcome(data) };
        } catch (e) {
            state.result = { ...state.result, outcome: { ok: false, text: serverError(e, 'shield.action_failed') } };
        }
        state.busy = false;
        render();
        if (state.onChange) state.onChange();
    }

    Omnia.shield = Omnia.shield || {};
    Omnia.shield.proposal = {
        mount, pickMeasure, submit, copy, markCopied, apply,
        parseSources, parseDays, packsOf, applyOutcome, buildBody, fromProposal, serverError
    };
})(window);
